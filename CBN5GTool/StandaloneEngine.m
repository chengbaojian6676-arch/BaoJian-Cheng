#import "CBNTrace.h"
#import "StandaloneEngine.h"
#import "WQAccess.h"
#import "WQHotdog.h"
#import <CoreTelephony/CTTelephonyNetworkInfo.h>
#import <CoreTelephony/CTCarrier.h>

#import <CommonCrypto/CommonDigest.h>
#import <sys/stat.h>
#ifndef UF_IMMUT
#define UF_IMMUT 0x0002
#endif
#import <sys/types.h>
#import <fcntl.h>
#import <unistd.h>
#import <errno.h>
#import <string.h>
#import <stdio.h>
#import <stdlib.h>
#import <sys/utsname.h>

// hotd0g 内部辅助符号（WQHotdog.m 中非 static 导出）
#import "WQHotdog.h"
extern BOOL wq_hotdog_supports(NSString *path);

static NSString * const kCBRoot        = @"/private/var/mobile/Library/Carrier Bundles";
static NSString * const kOverlayDir    = @"/private/var/mobile/Library/Carrier Bundles/Overlay";
static NSString * const kBundleLinksDir= @"/private/var/mobile/Library/Carrier Bundles/BundleLinks";
static NSString * const kCBLibDir      = @"/private/var/mobile/Library/Carrier Bundles/Library";
static NSString * const kPrefsLinkDir  = @"/private/var/mobile/Library/Carrier Bundles/Library/Preferences";
static NSString * const kQPEDir        = @"/private/var/mobile/Library/Carrier Bundles/QPE";
static NSString * const kQPEBundleDir  = @"/private/var/mobile/Library/Carrier Bundles/QPE/Default.bundle";
static NSString * const kCarrierLabDir = @"/private/var/mobile/Library/Carrier Bundles/CarrierLab.bundle";
static NSString * const kSigDir        = @"/private/var/mobile/Library/Carrier Bundles/CarrierLab.bundle/signatures";
static NSString * const kCBNBundle     = @"/System/Library/Carrier Bundles/iPhone/CBN_cn.bundle";
static NSString * const kSysDefaultBdl = @"/System/Library/Carrier Bundles/iPhone/Default.bundle";
static NSString * const kSysBundlesRoot = @"/System/Library/Carrier Bundles/iPhone";
static NSString * const kSAUsbDoneNotif = @"CBN5GSAUsbTaskDone";

static NSString * const kTargetPRIVersion = @"6.2.162";
static NSString * const kTargetPRIRelPath =
    @"../../../../../../private/var/mobile/Library/Carrier Bundles/CarrierLab.bundle/overrides_V53_V54_V57.der.pri";

static NSString * const kPRIAssetSHA = @"f8d5caf6a1a39e53a04ea2c68dd33e0e134073c516af121d97f712baa59ff383";
static NSString * const kSigCommonSHA = @"7e711539e11a3eae1e9f89534f3b8c29a30a743af9cc5146f6d9bd33afe9588c";
static NSString * const kSigOverrideSHA = @"769e055b155da66b4c66df0181c140598c76e200a0371784a4056fc470334642";

static NSError *SA_MakeErrorCode(NSInteger code, NSString *msg) {
    return [NSError errorWithDomain:@"SAGA" code:code userInfo:@{NSLocalizedDescriptionKey: msg ?: @"未知错误"}];
}
static NSError *SA_MakeError(NSString *msg) {
    return SA_MakeErrorCode(2, msg);
}

static void SA_NSUnlockCleanup(NSLock **_lock) {
    [* _lock unlock];
}

#pragma mark - 纯 C / Foundation 底层工具函数

static NSString *SA_SHA256Hex(NSData *data) {
    if (!data) return @"";
    unsigned char md[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, md);
    NSMutableString *ms = [NSMutableString stringWithCapacity:64];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [ms appendFormat:@"%02x", md[i]];
    return ms.lowercaseString;
}

static NSString *SA_ErrStr(int e) {
    return [NSString stringWithFormat:@"%s (errno %d)", strerror(e), e];
}

static BOOL SA_Lstat(NSString *path, struct stat *st) {
    memset(st, 0, sizeof(*st));
    return lstat(path.fileSystemRepresentation, st) == 0;
}

static NSString *SA_ReadLink(NSString *path) {
    char buf[PATH_MAX];
    ssize_t n = readlink(path.fileSystemRepresentation, buf, sizeof(buf) - 1);
    if (n < 0) return nil;
    buf[n] = '\0';
    return [NSString stringWithUTF8String:buf];
}

static BOOL SA_ExistsDir(NSString *path) {
    if (!path.length) return NO;
    struct stat st;
    if (stat(path.fileSystemRepresentation, &st) == 0) return S_ISDIR(st.st_mode);
    if (errno == EPERM || errno == EACCES) {
        wq_grant(path);
        if (stat(path.fileSystemRepresentation, &st) == 0) return S_ISDIR(st.st_mode);
    }
    return NO;
}

// 把软链 linkPath 的 readlink 目标（可能是相对路径）解析为规范化绝对路径
static NSString *SA_ResolvedLinkAbsPath(NSString *linkPath) {
    if (!linkPath.length) return nil;
    NSString *t = SA_ReadLink(linkPath);
    if (!t.length) return nil;
    if ([t hasPrefix:@"/"]) return [t stringByStandardizingPath];
    NSString *dir = [linkPath stringByDeletingLastPathComponent];
    return [[dir stringByAppendingPathComponent:t] stringByStandardizingPath];
}

static BOOL SA_ExistsSymlink(NSString *path, NSString **targetOut) {
    struct stat st;
    if (!SA_Lstat(path, &st)) return NO;
    if (!S_ISLNK(st.st_mode)) return NO;
    if (targetOut) *targetOut = SA_ReadLink(path);
    return YES;
}

// 给已存在路径或最近存在的祖先目录申请沙盒扩展授权（token 对子树生效）
static void SA_GrantUpTree(NSString *path) {
    NSString *p = path.stringByStandardizingPath;
    if ([p hasPrefix:@"/var/"]) p = [@"/private" stringByAppendingString:p];
    NSString *cur = p;
    for (int i = 0; i < 8 && cur.length > 1; i++) {
        struct stat st;
        if (lstat(cur.fileSystemRepresentation, &st) == 0) {
            wq_grant(cur);
            return;
        }
        cur = [cur stringByDeletingLastPathComponent];
    }
}

// 前向声明：SA_PrepareDirWritable 定义于后文
static BOOL SA_PrepareDirWritable(NSString *dir, NSMutableArray<NSString *> *createdDirs, NSString **errOut);

// 生成文件权限诊断信息（便于定位 root 属主文件导致的 EACCES）
static NSString *SA_PermDiag(NSString *path) {
    struct stat st;
    unsigned int fuid = 99999, fgid = 99999, fmode = 0, fflags = 0;
    if (SA_Lstat(path, &st)) {
        fuid = (unsigned int)st.st_uid;
        fgid = (unsigned int)st.st_gid;
        fmode = (unsigned int)(st.st_mode & 0777);
        fflags = (unsigned int)st.st_flags;
    }
    return [NSString stringWithFormat:@"[文件uid=%u 权限=%03o flags=0x%x 当前进程uid=%u]", fuid, fmode, fflags, (unsigned int)geteuid()];
}

// 底层通用写文件：优先原地覆写（行为与旧版一致）；若因文件属主/权限返回 EACCES/EPERM，
// 自动改用「同目录临时文件写入 + rename 原子替换」，绕过 root 属主只读文件的限制。
// 安全红线：绝不写入软链/非普通文件；同目录建临时文件保证同文件系统原子替换；失败自动清理临时文件，原文件保持原样。
static BOOL SA_WriteInPlace(NSString *path, NSData *data, NSString **errOut) {
    if (!data) {
        if (errOut) *errOut = SA_MakeError([NSString stringWithFormat:@"写入数据为空: %@", path]);
        return NO;
    }
    struct stat st;
    BOOL exists = SA_Lstat(path, &st);
    if (exists && !S_ISREG(st.st_mode)) {
        if (errOut) *errOut = [NSString stringWithFormat:@"拒绝写入非普通文件（可能为软链）: %@", path];
        return NO;
    }
    NSString *parentDir = [path stringByDeletingLastPathComponent];
    SA_GrantUpTree(parentDir);
    wq_grant(parentDir);
    wq_grant(path);

    const char *cpath = path.fileSystemRepresentation;

    // 辅助宏：将已打开 fd 写满并校验（成功返回 YES，失败 close 并设置 *errOut）
    // 说明：为保持旧版原地写语义，此处内联展开写入流程

    // ── 第一级：原地截断写入 ──
    int fd = open(cpath, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0 && (errno == EPERM || errno == EACCES)) {
        wq_grant(parentDir);
        wq_grant(path);
        fd = open(cpath, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
    }

    if (fd >= 0) {
        BOOL wOk = YES;
        int wErr = 0;
        NSString *stage = @"";
        if (ftruncate(fd, 0) != 0) { wOk = NO; wErr = errno; stage = @"ftruncate 失败"; }
        if (wOk && lseek(fd, 0, SEEK_SET) < 0) { wOk = NO; wErr = errno; stage = @"lseek 失败"; }
        const uint8_t *p = (const uint8_t *)data.bytes;
        NSUInteger total = data.length, off = 0;
        while (wOk && off < total) {
            ssize_t w = write(fd, p + off, total - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                wOk = NO; wErr = errno; stage = @"write 失败";
                break;
            }
            off += (NSUInteger)w;
        }
        if (wOk) fsync(fd);
        close(fd);
        if (wOk) {
            chmod(cpath, 0644);
            NSData *readBack = [NSData dataWithContentsOfFile:path];
            if (readBack && [SA_SHA256Hex(readBack) isEqualToString:SA_SHA256Hex(data)]) {
                return YES;
            }
            stage = @"写后读回哈希不一致";
            wErr = EIO;
            wOk = NO;
        }
        // 原地写中途失败：不盲走 rename，如实返回（若是 EACCES/EPERM 继续走下面的原子替换兜底）
        if (wErr != EACCES && wErr != EPERM) {
            if (errOut) *errOut = [NSString stringWithFormat:@"%@ %@: %@ %@", stage, path, SA_ErrStr(wErr), SA_PermDiag(path)];
            return NO;
        }
    } else {
        int e0 = errno;
        if (e0 != EACCES && e0 != EPERM) {
            if (errOut) *errOut = [NSString stringWithFormat:@"open 失败 %@: %@ %@", path, SA_ErrStr(e0), SA_PermDiag(path)];
            return NO;
        }
    }

    // ── 第二级兜底：仅对已存在的普通文件（非软链），走同目录临时文件 + rename 原子替换 ──
    // 触发场景：目标文件属主为 root（0644/0600/0444）导致 mobile 进程 open(O_WRONLY) 报 EACCES。
    // Unix 下只要父目录可写且无粘滞位限制，rename 可直接替换目标文件，新文件属主自动为当前进程(mobile)。
    if (exists) {
        // 先尝试轻量解锁（若当前进程恰好是属主则无需替换 inode）
        struct stat stNow;
        if (SA_Lstat(path, &stNow) && S_ISREG(st.st_mode)) {
            if (stNow.st_flags & UF_IMMUT) chflags(cpath, stNow.st_flags & ~UF_IMMUT);
            if ((stNow.st_mode & 0200) == 0) chmod(cpath, 0644);
        }
        int fd2 = open(cpath, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (fd2 >= 0) {
            BOOL w2 = (ftruncate(fd2, 0) == 0);
            const uint8_t *p = (const uint8_t *)data.bytes;
            NSUInteger total = data.length, off = 0;
            while (w2 && off < total) {
                ssize_t w = write(fd2, p + off, total - off);
                if (w < 0) { if (errno == EINTR) continue; w2 = NO; break; }
                off += (NSUInteger)w;
            }
            if (w2) fsync(fd2);
            close(fd2);
            if (w2) {
                chmod(cpath, 0644);
                NSData *rb = [NSData dataWithContentsOfFile:path];
                if (rb && [SA_SHA256Hex(rb) isEqualToString:SA_SHA256Hex(data)]) return YES;
            }
        }

        // 正式走临时文件原子替换
        struct stat stBefore;
        if (!SA_Lstat(path, &stBefore) || !S_ISREG(stBefore.st_mode)) {
            if (errOut) *errOut = [NSString stringWithFormat:@"目标已变为非普通文件，中止替换: %@ %@", path, SA_PermDiag(path)];
            return NO;
        }
        SA_PrepareDirWritable(parentDir, nil, nil);
        SA_GrantUpTree(parentDir);
        wq_grant(parentDir);

        NSString *baseName = path.lastPathComponent ?: @"file";
        NSString *tmpPath = [parentDir stringByAppendingPathComponent:[NSString stringWithFormat:@".%@.wtmp.XXXXXX", baseName]];
        char *tmpCStr = strdup(tmpPath.fileSystemRepresentation);
        if (!tmpCStr) {
            if (errOut) *errOut = SA_MakeError([NSString stringWithFormat:@"内存不足，无法替换 %@", path]);
            return NO;
        }
        int tfd = mkstemp(tmpCStr);
        if (tfd < 0) {
            int te = errno;
            free(tmpCStr);
            if (errOut) *errOut = [NSString stringWithFormat:@"创建临时文件失败 %@: %@ %@", parentDir, SA_ErrStr(te), SA_PermDiag(path)];
            return NO;
        }
        NSString *realTmp = [NSString stringWithUTF8String:tmpCStr];
        free(tmpCStr);
        wq_grant(realTmp);

        BOOL tOk = YES;
        int tErr = 0;
        NSString *tStage = @"write";
        const uint8_t *tp = (const uint8_t *)data.bytes;
        NSUInteger tTotal = data.length, tOff = 0;
        while (tOff < tTotal) {
            ssize_t w = write(tfd, tp + tOff, tTotal - tOff);
            if (w < 0) {
                if (errno == EINTR) continue;
                tOk = NO; tErr = errno; break;
            }
            tOff += (NSUInteger)w;
        }
        if (tOk && fchmod(tfd, 0644) != 0) { /* 权限设置失败不致命，rename 后再 chmod */ }
        if (tOk) fsync(tfd);
        close(tfd);
        tfd = -1;

        if (tOk) {
            // 保留原普通权限位（确保至少 0644 可读）并清掉用户锁
            chflags(realTmp.fileSystemRepresentation, 0);
            chmod(realTmp.fileSystemRepresentation, 0644);
            // 若 rename 因目标文件 uchg 被拒，先对目标清 uchg 再重试一次
            wq_grant(realTmp);
            wq_grant(parentDir);
            if (rename(realTmp.fileSystemRepresentation, cpath) != 0) {
                int re1 = errno;
                if (re1 == EPERM || re1 == EACCES || re1 == EBUSY) {
                    struct stat stT;
                    if (SA_Lstat(path, &stT)) {
                        chflags(cpath, stT.st_flags & ~UF_IMMUT);
                        wq_grant(path);
                    }
                }
                if (rename(realTmp.fileSystemRepresentation, cpath) != 0) {
                    tOk = NO; tErr = errno; tStage = @"原子替换 rename 失败";
                }
            }
        }
        if (tOk) {
            chmod(cpath, 0644);
            chown(cpath, 501, 501); // 已是属主时忽略权限错误
            NSData *rb = [NSData dataWithContentsOfFile:path];
            if (rb && [SA_SHA256Hex(rb) isEqualToString:SA_SHA256Hex(data)]) {
                return YES;
            }
            tOk = NO; tErr = EIO; tStage = @"替换后读回哈希不一致";
        }

        // 兜底也失败：清理临时文件，原文件未被原地截断破坏
        unlink(realTmp.fileSystemRepresentation);
        if (errOut) *errOut = [NSString stringWithFormat:@"%@ %@: %@ %@", tStage, path, SA_ErrStr(tErr), SA_PermDiag(path)];
        return NO;
    }

    if (errOut) *errOut = [NSString stringWithFormat:@"open 失败 %@: Permission denied %@ (非原地权限问题)", path, SA_PermDiag(path)];
    return NO;
}

// 准备目录可写（去 uchg、0755、必要时 mkdir）。createdDirs 记录新建的目录用于回滚 rmdir
// 安全红线：CBRoot 及其上级系统目录只确保存在与授权，绝不修改权限或 flags
static BOOL SA_PrepareDirWritable(NSString *dir, NSMutableArray<NSString *> *createdDirs, NSString **errOut) {
    NSString *cbPrefix = [kCBRoot stringByAppendingString:@"/"];
    BOOL isInsideCB = [dir hasPrefix:cbPrefix];
    BOOL isCBRoot = [dir isEqualToString:kCBRoot];

    struct stat st;
    BOOL ex = SA_Lstat(dir, &st);
    if (!ex && (errno == EPERM || errno == EACCES)) {
        SA_GrantUpTree(dir);
        wq_grant(dir);
        ex = SA_Lstat(dir, &st);
    }

    if (!ex) {
        NSString *parent = [dir stringByDeletingLastPathComponent];
        if (parent.length > 1) {
            if (!SA_PrepareDirWritable(parent, createdDirs, errOut)) return NO;
        }
        SA_GrantUpTree(parent);
        wq_grant(parent);
        BOOL didCreate = NO;
        if (mkdir(dir.fileSystemRepresentation, 0755) == 0) {
            didCreate = YES;
        } else if (errno != EEXIST) {
            int e = errno;
            if (errOut) *errOut = [NSString stringWithFormat:@"mkdir 失败 %@: %@", dir, SA_ErrStr(e)];
            return NO;
        }
        if (didCreate && createdDirs && ![createdDirs containsObject:dir]) {
            [createdDirs addObject:dir];
        }
        if (!SA_Lstat(dir, &st)) {
            if (errOut) *errOut = [NSString stringWithFormat:@"新建目录后仍无法访问: %@", dir];
            return NO;
        }
    }

    if (!S_ISDIR(st.st_mode)) {
        if (errOut) *errOut = [NSString stringWithFormat:@"目标不是目录（拒绝操作）: %@", dir];
        return NO;
    }

    // 系统根层目录（CBRoot 本身或更上层）只确认可访问，绝不动 mode / flags
    if (!isInsideCB && !isCBRoot) {
        wq_grant(dir);
        return YES;
    }

    wq_grant(dir);
    if ((st.st_flags & UF_IMMUT) != 0) {
        chflags(dir.fileSystemRepresentation, st.st_flags & ~UF_IMMUT);
    }
    if (chmod(dir.fileSystemRepresentation, 0755) != 0) {
        wq_grant(dir);
        if (chmod(dir.fileSystemRepresentation, 0755) != 0) {
            int e = errno;
            if (errOut) *errOut = [NSString stringWithFormat:@"chmod 0755 失败 %@: %@", dir, SA_ErrStr(e)];
            return NO;
        }
    }
    if (SA_Lstat(dir, &st) && (st.st_flags & UF_IMMUT) != 0) {
        chflags(dir.fileSystemRepresentation, st.st_flags & ~UF_IMMUT);
    }
    return YES;
}

// 给目录加锁：先 chmod，后 chflags（与 LockIPCC 顺序完全一致）
static BOOL SA_ApplyDirMode(NSString *dir, mode_t mode, BOOL setImmutable, NSString **errOut) {
    wq_grant(dir);
    struct stat st;
    unsigned int curFlags = SA_Lstat(dir, &st) ? st.st_flags : 0;
    if ((curFlags & UF_IMMUT) != 0) {
        chflags(dir.fileSystemRepresentation, curFlags & ~UF_IMMUT);
    }
    if (chmod(dir.fileSystemRepresentation, mode) != 0) {
        wq_grant(dir);
        if (chmod(dir.fileSystemRepresentation, mode) != 0) {
            if (errOut) *errOut = [NSString stringWithFormat:@"chmod %o 失败 %@: %@", mode, dir, SA_ErrStr(errno)];
            return NO;
        }
    }
    if (setImmutable) {
        unsigned int f = SA_Lstat(dir, &st) ? st.st_flags : 0;
        if (chflags(dir.fileSystemRepresentation, f | UF_IMMUT) != 0) {
            wq_grant(dir);
            chflags(dir.fileSystemRepresentation, f | UF_IMMUT);
        }
        // 读取确认 uchg 状态（记录日志，不硬中止）
        if (SA_Lstat(dir, &st) && (st.st_flags & UF_IMMUT) == 0) {
            NSLog(@"[5GA] warning: chflags UF_IMMUT not set on %@", dir);
        }
    }
    return YES;
}

static BOOL SA_EnsureSymlink(NSString *linkPath, NSString *targetPath, NSString **errOut) {
    NSString *parentDir = [linkPath stringByDeletingLastPathComponent];
    NSString *existingTarget = nil;
    if (SA_ExistsSymlink(linkPath, &existingTarget)) {
        if ([existingTarget isEqualToString:targetPath]) return YES;
    }
    struct stat st;
    if (SA_Lstat(linkPath, &st)) {
        if (S_ISDIR(st.st_mode)) {
            if (errOut) *errOut = [NSString stringWithFormat:@"软链位置存在真实目录，拒绝删除: %@", linkPath];
            return NO;
        }
        if (unlink(linkPath.fileSystemRepresentation) != 0) {
            SA_PrepareDirWritable(parentDir, nil, nil);
            wq_grant(parentDir);
            wq_grant(linkPath);
            if (unlink(linkPath.fileSystemRepresentation) != 0) {
                int e = errno;
                if (errOut) *errOut = [NSString stringWithFormat:@"unlink 旧软链失败 %@: %@", linkPath, SA_ErrStr(e)];
                return NO;
            }
        }
    }
    if (symlink(targetPath.fileSystemRepresentation, linkPath.fileSystemRepresentation) != 0) {
        SA_PrepareDirWritable(parentDir, nil, nil);
        wq_grant(parentDir);
        if (symlink(targetPath.fileSystemRepresentation, linkPath.fileSystemRepresentation) != 0) {
            int e = errno;
            if (errOut) *errOut = [NSString stringWithFormat:@"symlink 失败 %@ -> %@: %@", linkPath, targetPath, SA_ErrStr(e)];
            return NO;
        }
    }
    NSString *checkT = nil;
    if (!SA_ExistsSymlink(linkPath, &checkT) || ![checkT isEqualToString:targetPath]) {
        if (errOut) *errOut = [NSString stringWithFormat:@"软链读回校验失败: %@", linkPath];
        return NO;
    }
    return YES;
}

// 递归复制目录（用于从系统复制 Default.bundle；所有新建文件/目录记录以便回滚）
static BOOL SA_CopyDirTree(NSString *src, NSString *dst, NSMutableArray<NSString *> *createdFiles, NSMutableArray<NSString *> *createdDirs, NSString **errOut) {
    if (!SA_PrepareDirWritable(dst, createdDirs, errOut)) return NO;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray *items = [fm contentsOfDirectoryAtPath:src error:nil];
    if (!items) {
        if (errOut) *errOut = [NSString stringWithFormat:@"无法列出源目录 %@", src];
        return NO;
    }
    for (NSString *name in items) {
        NSString *sPath = [src stringByAppendingPathComponent:name];
        NSString *dPath = [dst stringByAppendingPathComponent:name];
        NSString *lnTarget = nil;
        if (SA_ExistsSymlink(sPath, &lnTarget)) {
            if (symlink(lnTarget.fileSystemRepresentation, dPath.fileSystemRepresentation) == 0 && createdFiles) {
                [createdFiles addObject:dPath]; // 记录创建的软链（unlink 也可删）
            }
        } else {
            struct stat st;
            if (SA_Lstat(sPath, &st) && S_ISDIR(st.st_mode)) {
                if (!SA_CopyDirTree(sPath, dPath, createdFiles, createdDirs, errOut)) return NO;
            } else {
                NSData *d = [NSData dataWithContentsOfFile:sPath];
                if (!d) {
                    if (errOut) *errOut = [NSString stringWithFormat:@"读取系统文件失败 %@", sPath];
                    return NO;
                }
                struct stat dstSt;
                BOOL dstExisted = SA_Lstat(dPath, &dstSt);
                if (!SA_WriteInPlace(dPath, d, errOut)) return NO;
                if (!dstExisted && createdFiles) [createdFiles addObject:dPath];
            }
        }
    }
    return YES;
}

#pragma mark - StandaloneEngine

@interface StandaloneEngine ()
@property (nonatomic, assign) BOOL usbTaskRunning;
@property (nonatomic, strong) NSString *lastUsbTaskId;
@property (nonatomic, strong) NSTimer *usbTimer;
@property (nonatomic, copy) void (^logHandler)(NSString *message);
- (void)pollUsbTaskTick;
- (NSArray<NSDictionary *> *)bundledAssetsSpecForCarrierType:(NSString *)type;
- (NSDictionary *)officialBaseDictForCarrierType:(NSString *)type;
- (BOOL)restoreLastSnapshotWithError:(NSError **)error;
- (BOOL)restoreFromSnapshotDirUnlocked:(NSString *)baseDir error:(NSError **)error;
- (BOOL)installOtherCarrierForSlot:(NSString *)s carrierType:(NSString *)cType error:(NSError **)error;
- (void)writeCreatedFiles:(NSArray *)cf dirs:(NSArray *)cd toSnapshotDir:(NSString *)dir mergeWithBaseline:(BOOL)merge;
@property (nonatomic, strong) NSLock *opLock;
@property (nonatomic, strong) NSMutableArray<NSString *> *runtimeCreatedFiles;
@property (nonatomic, strong) NSMutableArray<NSString *> *runtimeCreatedDirs;
@end

@implementation StandaloneEngine

+ (instancetype)sharedEngine {
    static StandaloneEngine *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [[StandaloneEngine alloc] init]; });
    return s;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _opLock = [[NSLock alloc] init];
        _runtimeCreatedFiles = [NSMutableArray array];
        _runtimeCreatedDirs = [NSMutableArray array];
    }
    return self;
}

- (void)setLogHandler:(void (^)(NSString *))handler {
    // 修复 v1.1 / v6.0 致命 Bug：此处曾写成 self.logHandler = handler 导致无限递归 setter 死循环，
    // 主线程卡死 20 秒触发 iOS watchdog (0x8BADF00D)，表现为白屏后闪退。直接赋值 ivar 并 copy block。
    _logHandler = [handler copy];
}

- (void)log:(NSString *)fmt, ... {
    va_list args;
    va_start(args, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);
    NSLog(@"[5GA助手] %@", msg);

    // 同步落盘到 Documents/engine_log.txt，方便连接数据线用电脑直接拉取（也便于 App 内日志中心查看）
    @try {
        static NSDateFormatter *tf = nil;
        static dispatch_once_t onceTok;
        dispatch_once(&onceTok, ^{
            tf = [[NSDateFormatter alloc] init];
            tf.dateFormat = @"HH:mm:ss.SSS";
        });
        NSString *line = [NSString stringWithFormat:@"%@  %@\n", [tf stringFromDate:[NSDate date]], msg];
        NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding];
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        if (docs) {
            NSString *path = [docs stringByAppendingPathComponent:@"engine_log.txt"];
            @synchronized (self) {
                NSFileManager *fm = NSFileManager.defaultManager;
                unsigned long long sz = [fm attributesOfItemAtPath:path error:nil].fileSize;
                if (sz > 1024 * 1024) {
                    NSData *head = [@"--- (早期日志已自动滚动清理，重新记录) ---\n" dataUsingEncoding:NSUTF8StringEncoding];
                    NSMutableData *d = [NSMutableData dataWithData:head];
                    [d appendData:data];
                    [d writeToFile:path atomically:YES];
                } else if (![fm fileExistsAtPath:path]) {
                    [data writeToFile:path atomically:YES];
                } else {
                    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
                    [fh seekToEndOfFile];
                    [fh writeData:data];
                    [fh closeFile];
                }
            }
        }
    } @catch (__unused NSException *ex) {}

    if (self.logHandler) self.logHandler(msg);
}

- (void)reportProgress:(NSInteger)step total:(NSInteger)total title:(NSString *)title {
    CBNProgressBlock block = self.progressHandler;
    if (!block) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        block(step, total, title);
    });
}

#pragma mark - 路径与配置辅助

- (NSString *)normalizeSlot:(NSString *)slot {
    return [slot isEqualToString:@"1"] ? @"1" : @"2";
}

- (NSString *)mccmncForSlot:(NSString *)slot {
    @try {
        CTTelephonyNetworkInfo *ti = [[CTTelephonyNetworkInfo alloc] init];
        NSDictionary *provs = ti.serviceSubscriberCellularProviders;
        CTCarrier *c = provs[[self normalizeSlot:slot]];
        if (!c && provs.count == 2) {
            NSString *altKey = [[self normalizeSlot:slot] isEqualToString:@"1"] ? @"0" : @"1";
            c = provs[altKey];
        }
        NSString *mcc = c.mobileCountryCode ?: @"";
        NSString *mnc = c.mobileNetworkCode ?: @"";
        if (mcc.length == 0 || mnc.length == 0) return @"";
        NSString *full = [mcc stringByAppendingString:mnc];
        return full;
    } @catch (__unused NSException *ex) {}
    return @"";
}

- (NSString *)carrierNameForSlot:(NSString *)slot {
    @try {
        CTTelephonyNetworkInfo *ti = [[CTTelephonyNetworkInfo alloc] init];
        CTCarrier *c = ti.serviceSubscriberCellularProviders[[self normalizeSlot:slot]];
        return c.carrierName ?: @"";
    } @catch (__unused NSException *ex) {}
    return @"";
}

- (NSString *)suggestedCBNSlot {
    for (NSString *sl in @[@"2", @"1"]) {
        NSString *m = [self mccmncForSlot:sl];
        NSString *cn = [self carrierNameForSlot:sl];
        if ([m isEqualToString:@"46015"] || [cn containsString:@"广电"] || [cn.lowercaseString containsString:@"broadnet"]) {
            return sl;
        }
    }
    return @"2";
}

- (NSString *)systemBundleForMCCMNC:(NSString *)mccmnc {
    if (mccmnc.length < 5) return nil;
    // 常见运营商 MNC 先精确映射
    static NSDictionary *map = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        map = @{
            @"CMCC_cn.bundle": @[@"46000", @"46002", @"46004", @"46007", @"46008", @"46013"],
            @"Unicom_cn.bundle": @[@"46001", @"46006", @"46009", @"46010"],
            @"ChinaTelecom_USIM_cn.bundle": @[@"46003", @"46005", @"46011", @"46012"],
            @"SingTel_sg.bundle": @[@"52501"]
        };
    });
    NSString *base = @"/System/Library/Carrier Bundles/iPhone";
    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *bname in map) {
        if ([map[bname] containsObject:mccmnc]) {
            NSString *p = [base stringByAppendingPathComponent:bname];
            if (SA_ExistsDir(p)) return p;
        }
    }
    // 遍历系统运营商包匹配 SupportedSIMs
    NSArray *all = [fm contentsOfDirectoryAtPath:base error:nil] ?: @[];
    for (NSString *name in all) {
        if (![name hasSuffix:@".bundle"]) continue;
        NSString *bp = [base stringByAppendingPathComponent:name];
        NSArray *plists = [fm contentsOfDirectoryAtPath:bp error:nil] ?: @[];
        for (NSString *pf in plists) {
            if (![pf hasSuffix:@".plist"]) continue;
            NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:[bp stringByAppendingPathComponent:pf]];
            id sims = d[@"SupportedSIMs"];
            if ([sims isKindOfClass:[NSArray class]] && [sims containsObject:mccmnc]) return bp;
        }
    }
    return nil;
}


- (NSArray<NSString *> *)workDirsForSlot:(NSString *)slot {
    return @[kBundleLinksDir, kCBLibDir, kPrefsLinkDir, kOverlayDir];
}

- (NSArray<NSString *> *)linkPathsForSlot:(NSString *)slot {
    NSString *s = [self normalizeSlot:slot];
    return @[
        [kBundleLinksDir stringByAppendingPathComponent:[NSString stringWithFormat:@"Carrier%@Bundle.bundle", s]],
        [kBundleLinksDir stringByAppendingPathComponent:[NSString stringWithFormat:@"Operator%@Bundle.bundle", s]] ,
        [kPrefsLinkDir stringByAppendingPathComponent:[NSString stringWithFormat:@"com.apple.carrier_%@.plist", s]],
        [kPrefsLinkDir stringByAppendingPathComponent:[NSString stringWithFormat:@"com.apple.operator_%@.plist", s]],
        [kBundleLinksDir stringByAppendingPathComponent:@"CarrierDefault.bundle"]
    ];
}

- (NSArray<NSDictionary *> *)bundledAssetsSpec {
    return @[
        @{@"src": @"cbn_official_6162.der.pri", @"dst": [kCarrierLabDir stringByAppendingPathComponent:@"overrides_V53_V54_V57.der.pri"], @"sha": kPRIAssetSHA},
        @{@"src": @"cbn_sig_common.plist",      @"dst": [kSigDir stringByAppendingPathComponent:@"common.plist"], @"sha": kSigCommonSHA},
        @{@"src": @"cbn_sig_override.plist",    @"dst": [kSigDir stringByAppendingPathComponent:@"overrides_V53_V54_V57.plist"], @"sha": kSigOverrideSHA},
        @{@"src": @"cbn_sig_override.plist",    @"dst": [kSigDir stringByAppendingPathComponent:@"overrides_V64AP.plist"], @"sha": kSigOverrideSHA},
    ];
}

// 提取本机硬件代号（例如 V64）：先扫 Overlay 已有文件名，再默认 V64
- (NSString *)detectHardwareCode {
    NSArray *files = [NSFileManager.defaultManager contentsOfDirectoryAtPath:kOverlayDir error:nil];
    NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"^device\\+carrier\\+[0-9]+\\+([A-Z0-9]+)\\+" options:0 error:nil];
    for (NSString *f in files) {
        NSTextCheckingResult *m = [re firstMatchInString:f options:0 range:NSMakeRange(0, f.length)];
        if (m && m.numberOfRanges >= 2) {
            NSString *code = [f substringWithRange:[m rangeAtIndex:1]];
            if (code.length > 0) return code;
        }
    }
    return @"V64";
}

// 扫描 Overlay 下属于 46015 的全部 plist 文件
- (NSArray<NSString *> *)existingCBNOverlayPaths {
    NSArray *files = [NSFileManager.defaultManager contentsOfDirectoryAtPath:kOverlayDir error:nil] ?: @[];
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    for (NSString *f in files) {
        if ([f hasPrefix:@"device+carrier+46015"] && [f hasSuffix:@".plist"]) {
            [out addObject:[kOverlayDir stringByAppendingPathComponent:f]];
        }
    }
    return out;
}

// 查找系统 CBN_cn.bundle 中匹配本机 46015 模板的路径（优先 73.0）
- (NSString *)findSystemTemplateOverlayPath {
    NSString *hw = [self detectHardwareCode];
    NSArray *files = [NSFileManager.defaultManager contentsOfDirectoryAtPath:kCBNBundle error:nil] ?: @[];
    NSString *prefix = [NSString stringWithFormat:@"device+carrier+46015+%@+", hw];
    NSString *best = nil;
    for (NSString *f in files) {
        if (![f hasPrefix:prefix] || ![f hasSuffix:@".plist"]) continue;
        if ([f containsString:@"73.0"]) return [kCBNBundle stringByAppendingPathComponent:f];
        if (!best) best = [kCBNBundle stringByAppendingPathComponent:f];
    }
    // 若本机 hw 未匹配到，退而搜索任意 73.0 46015 模板
    if (!best) {
        for (NSString *f in files) {
            if ([f hasPrefix:@"device+carrier+46015"] && [f hasSuffix:@".plist"] && [f containsString:@"73.0"]) {
                return [kCBNBundle stringByAppendingPathComponent:f];
            }
        }
    }
    return best;
}

// 内置兜底的广电 73.0 字典（与实测生效参数一致，运行时再统一覆写两键）
- (NSDictionary *)fallbackCBNDictionary {
    NSString *p = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:@"cbn_73_fallback.plist"];
    NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:p];
    if (d.count > 10) return d;
    return @{
        @"DerPriFileName": kTargetPRIRelPath,
        @"DerPriFileVersion": kTargetPRIVersion,
        @"Show5GStandaloneSwitch": @YES,
        @"ShowVoNRSwitch": @YES,
        @"SupportsVoNR": @YES,
        @"ShowVolteSwitch": @YES,
        @"Enable5GStandaloneByDefault": @YES
    };
}

// 决定主软链指向的 Overlay 文件路径与原字典底稿。
// 原则（完全对齐真机已生效状态）：只写主软链指向的 73.0 文件，绝不动系统维护的 74.0.2 等其它 Overlay！
- (NSDictionary *)planOverlayTargets {
    NSArray<NSString *> *existing = [self existingCBNOverlayPaths];
    NSString *primary = nil;
    NSDictionary *baseDict = nil;

    // 1) 优先复用 Overlay 中已存在的 73.0
    for (NSString *p in existing) {
        if ([p.lastPathComponent containsString:@"73.0"]) {
            primary = p;
            baseDict = [NSDictionary dictionaryWithContentsOfFile:p];
            if (baseDict) break;
        }
    }

    // 2) 全新机器（无 73.0）：优先用系统 CommCenter 已为 46015 实时生成的 Overlay（如 74.0.2，含完整本机 IMS/APN 参数）做底稿
    if (!primary) {
        NSString *hw = [self detectHardwareCode];
        NSArray *sortedExisting = [existing sortedArrayUsingComparator:^NSComparisonResult(NSString *a, NSString *b) {
            return [b.lastPathComponent compare:a.lastPathComponent]; // 版本号高的优先（74.0.2 优先于其它）
        }];
        for (NSString *p in sortedExisting) {
            NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:p];
            if (d.count > 10) {
                baseDict = d;
                [self log:@"  使用系统实时生成的 %@ 作为 73.0 底稿（完整保留本机 IMS/APN 参数）", p.lastPathComponent];
                break;
            }
        }
        if (!baseDict) {
            // 3) 若系统还没在 Overlay 生成 46015 文件，尝试系统 CBN_cn.bundle 模板
            NSString *tmplPath = [self findSystemTemplateOverlayPath];
            if (tmplPath) baseDict = [NSDictionary dictionaryWithContentsOfFile:tmplPath];
            if (!baseDict) {
                NSString *carrierPlist = [kCBNBundle stringByAppendingPathComponent:@"carrier.plist"];
                baseDict = [NSDictionary dictionaryWithContentsOfFile:carrierPlist];
            }
            if (!baseDict) baseDict = [self fallbackCBNDictionary];
        }
        NSString *newFileName = [NSString stringWithFormat:@"device+carrier+46015+%@+73.0.plist", hw];
        primary = [kOverlayDir stringByAppendingPathComponent:newFileName];
    }

    if (!baseDict) baseDict = [self fallbackCBNDictionary];
    return @{@"primary": primary, @"dict": baseDict};
}

// 补齐另一卡槽（非广电卡）软链：只建原本不存在的软链，绝不改动另一张卡的 Overlay 文件内容！
- (void)ensureOtherSlotLinksIfNeededForTargetSlot:(NSString *)s createdFiles:(NSMutableArray *)createdFiles createdDirs:(NSMutableArray *)createdDirs {
    NSString *other = [s isEqualToString:@"1"] ? @"2" : @"1";
    NSString *mccmnc = [self mccmncForSlot:other];
    if (mccmnc.length == 0) {
        [self log:@"  另一卡槽（卡 %@）未检测到 SIM 卡运营商信息，跳过补链。", other];
        return;
    }
    [self log:@"  检查另一卡槽（卡 %@，运营商号 %@）软链一致性（只补缺、不改原配置）…", other, mccmnc];
    NSString *otherBundle = [self systemBundleForMCCMNC:mccmnc];
    NSString *cBL = [kBundleLinksDir stringByAppendingPathComponent:[NSString stringWithFormat:@"Carrier%@Bundle.bundle", other]];
    NSString *oBL = [kBundleLinksDir stringByAppendingPathComponent:[NSString stringWithFormat:@"Operator%@Bundle.bundle", other]];

    if (otherBundle.length > 0) {
        for (NSString *lp in @[cBL, oBL]) {
            struct stat st;
            if (!SA_Lstat(lp, &st)) { // 原本不存在才建
                NSString *pe = nil;
                if (SA_EnsureSymlink(lp, otherBundle, &pe)) {
                    [createdFiles addObject:lp];
                    [self log:@"    已补齐 %@ → %@", lp.lastPathComponent, otherBundle.lastPathComponent];
                }
            }
        }
    }

    // 找该卡现有 Overlay 文件（优先 73.0，否则系统生成的版本文件；只链接不修改内容）
    NSArray *files = [NSFileManager.defaultManager contentsOfDirectoryAtPath:kOverlayDir error:nil] ?: @[];
    NSString *prefix = [NSString stringWithFormat:@"device+carrier+%@+", mccmnc];
    NSMutableArray *cands = [NSMutableArray array];
    for (NSString *f in files) {
        if ([f hasPrefix:prefix] && [f hasSuffix:@".plist"]) [cands addObject:[kOverlayDir stringByAppendingPathComponent:f]];
    }
    NSString *otherOv = nil;
    for (NSString *p in cands) {
        if ([p.lastPathComponent containsString:@"73.0"]) { otherOv = p; break; }
    }
    if (!otherOv) otherOv = [[cands sortedArrayUsingSelector:@selector(compare:)] lastObject];
    if (otherOv.length > 0) {
        NSString *cPL = [kPrefsLinkDir stringByAppendingPathComponent:[NSString stringWithFormat:@"com.apple.carrier_%@.plist", other]];
        NSString *oPL = [kPrefsLinkDir stringByAppendingPathComponent:[NSString stringWithFormat:@"com.apple.operator_%@.plist", other]];
        for (NSString *lp in @[cPL, oPL]) {
            struct stat st;
            if (!SA_Lstat(lp, &st)) {
                NSString *pe = nil;
                if (SA_EnsureSymlink(lp, otherOv, &pe)) {
                    [createdFiles addObject:lp];
                    [self log:@"    已补齐 %@ → %@", lp.lastPathComponent, otherOv.lastPathComponent];
                }
            }
        }
    } else {
        [self log:@"    未找到卡 %@ 现有 Overlay 文件，保持其系统默认路径不动。", other];
    }
}

#pragma mark - 全运营商通用辅助

- (NSString *)carrierTitleForType:(NSString *)type {
    if ([type isEqualToString:@"cbn"]) return @"中国广电";
    if ([type isEqualToString:@"cmcc"]) return @"中国移动";
    if ([type isEqualToString:@"unicom"]) return @"中国联通";
    if ([type isEqualToString:@"telecom"]) return @"中国电信";
    if ([type isEqualToString:@"singtel"]) return @"新加坡 Singtel";
    return @"未识别运营商";
}

- (NSArray<NSString *> *)mccmncListForCarrierType:(NSString *)type {
    if ([type isEqualToString:@"cbn"]) return @[@"46015"];
    if ([type isEqualToString:@"cmcc"]) return @[@"46000", @"46002", @"46004", @"46007", @"46008", @"46013"];
    if ([type isEqualToString:@"unicom"]) return @[@"46001", @"46006", @"46009", @"46010"];
    if ([type isEqualToString:@"telecom"]) return @[@"46011", @"46003", @"46005", @"46012"];
    if ([type isEqualToString:@"singtel"]) return @[@"52501"];
    return @[];
}

- (NSString *)bundleNameForCarrierType:(NSString *)type {
    if ([type isEqualToString:@"cbn"]) return @"CBN_cn.bundle";
    if ([type isEqualToString:@"cmcc"]) return @"CMCC_cn.bundle";
    if ([type isEqualToString:@"unicom"]) return @"Unicom_cn.bundle";
    if ([type isEqualToString:@"telecom"]) return @"ChinaTelecom_USIM_cn.bundle";
    if ([type isEqualToString:@"singtel"]) return @"SingTel_sg.bundle";
    return @"";
}

- (NSString *)priBundleDirNameForCarrierType:(NSString *)type {
    if ([type isEqualToString:@"cmcc"]) return @"CMCC5GA.bundle";
    if ([type isEqualToString:@"unicom"]) return @"Unicom5GA.bundle";
    if ([type isEqualToString:@"telecom"]) return @"Telecom5GA.bundle";
    if ([type isEqualToString:@"singtel"]) return @"Singtel5GA.bundle";
    return @"CarrierLab.bundle";
}

- (NSString *)priRelPathForCarrierType:(NSString *)type {
    return [NSString stringWithFormat:@"../../../../../../private/var/mobile/Library/Carrier Bundles/%@/overrides_V53_V54_V57.der.pri", [self priBundleDirNameForCarrierType:type]];
}

- (NSString *)priAbsPathForCarrierType:(NSString *)type {
    return [NSString stringWithFormat:@"%@/%@/overrides_V53_V54_V57.der.pri", kCBRoot, [self priBundleDirNameForCarrierType:type]];
}

- (NSString *)carrierTypeFromMCCMNC:(NSString *)code {
    if (code.length < 5) return nil;
    for (NSString *t in @[@"cbn", @"cmcc", @"unicom", @"telecom", @"singtel"]) {
        if ([[self mccmncListForCarrierType:t] containsObject:code]) return t;
        // 前缀匹配（如 46012 已在列表，双保险按前 4~5 位精确码表匹配）
    }
    return nil;
}

- (NSString *)carrierTypeForSlotAuto:(NSString *)slot {
    NSString *simCode = [self mccmncForSlot:slot];
    NSString *t = [self carrierTypeFromMCCMNC:simCode];
    if (t) return t;

    // SIM 上报为空或被卡贴伪装成国外号码时，辅助参考该卡当前软链指向的 Overlay 文件名
    NSString *s = [self normalizeSlot:slot];
    NSString *plistLink = [kPrefsLinkDir stringByAppendingPathComponent:[NSString stringWithFormat:@"com.apple.carrier_%@.plist", s]];
    char buf[1024];
    ssize_t n = readlink(plistLink.fileSystemRepresentation, buf, sizeof(buf) - 1);
    if (n > 0) {
        buf[n] = '\0';
        NSString *targetName = [NSString stringWithUTF8String:buf];
        NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"device\\+carrier\\+([0-9]{5,6})\\+" options:0 error:nil];
        NSTextCheckingResult *match = [re firstMatchInString:targetName options:0 range:NSMakeRange(0, targetName.length)];
        if (match) {
            NSString *code = [targetName substringWithRange:[match rangeAtIndex:1]];
            t = [self carrierTypeFromMCCMNC:code];
            if (t) return t;
        }
    }

    // 再参考卡槽名称描述
    NSString *cname = [self carrierNameForSlot:slot] ?: @"";
    if ([cname containsString:@"广电"]) return @"cbn";
    if ([cname containsString:@"移动"]) return @"cmcc";
    if ([cname containsString:@"联通"]) return @"unicom";
    if ([cname containsString:@"电信"]) return @"telecom";
    if ([cname.lowercaseString containsString:@"singtel"]) return @"singtel";
    return @"unknown";
}

- (NSString *)normalizeCarrierType:(NSString *)type forSlot:(NSString *)slot {
    NSArray *valid = @[@"cbn", @"cmcc", @"unicom", @"telecom", @"singtel"];
    if (type && [valid containsObject:type]) return type;
    return [self carrierTypeForSlotAuto:slot];
}

- (NSDictionary *)carrierInfoForSlot:(NSString *)slot forcedType:(NSString *)forcedType {
    NSString *s = [self normalizeSlot:slot];
    NSString *type = [self normalizeCarrierType:forcedType forSlot:s];
    NSString *simCode = [self mccmncForSlot:s] ?: @"";
    NSArray *list = [self mccmncListForCarrierType:type];
    NSString *mccmnc = list.count ? list[0] : simCode;
    if (simCode.length >= 5 && [list containsObject:simCode]) mccmnc = simCode;
    NSString *plmnPref = [[NSUserDefaults standardUserDefaults] stringForKey:[NSString stringWithFormat:@"plmn_pref_%@", s]] ?: @"auto";
    BOOL plmnManual = (plmnPref.length == 5 && [list containsObject:plmnPref]);
    if (plmnManual) mccmnc = plmnPref;

    NSString *bName = [self bundleNameForCarrierType:type];
    NSString *baseSys = @"/System/Library/Carrier Bundles/iPhone";
    NSString *bundlePath = bName.length ? [baseSys stringByAppendingPathComponent:bName] : nil;
    BOOL bundleFound = bundlePath ? SA_ExistsDir(bundlePath) : NO;
    if (!bundleFound && mccmnc.length >= 5) {
        NSString *alt = [self systemBundleForMCCMNC:mccmnc];
        if (alt.length) { bundlePath = alt; bundleFound = YES; bName = alt.lastPathComponent; }
    }
    return @{
        @"slot": s,
        @"type": type,
        @"title": [self carrierTitleForType:type],
        @"mccmnc": mccmnc ?: @"",
        @"mccmncList": list,
        @"simMCCMNC": simCode,
        @"plmnManual": @(plmnManual),
        @"plmnPref": plmnPref ?: @"auto",
        @"bundleName": bName ?: @"",
        @"bundlePath": bundlePath ?: @"",
        @"bundleFound": @(bundleFound)
    };
}

- (NSArray<NSString *> *)existingOverlayPathsForMCCMNCList:(NSArray<NSString *> *)mccList {
    NSArray *files = [NSFileManager.defaultManager contentsOfDirectoryAtPath:kOverlayDir error:nil] ?: @[];
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    for (NSString *f in files) {
        if (![f hasSuffix:@".plist"] || ![f hasPrefix:@"device+carrier+"]) continue;
        for (NSString *code in mccList) {
            if ([f hasPrefix:[NSString stringWithFormat:@"device+carrier+%@+", code]]) {
                [out addObject:[kOverlayDir stringByAppendingPathComponent:f]];
                break;
            }
        }
    }
    return out;
}

- (NSDictionary *)planOverlayTargetsForCarrierInfo:(NSDictionary *)info {
    NSArray<NSString *> *mccList = info[@"mccmncList"] ?: @[];
    NSString *mcc = info[@"mccmnc"] ?: (mccList.firstObject ?: @"46015");
    BOOL isCBN = [info[@"type"] isEqualToString:@"cbn"];
    NSArray<NSString *> *existing = [self existingOverlayPathsForMCCMNCList:mccList];
    NSString *primary = nil;
    NSDictionary *baseDict = nil;

    // 1) 广电优先复用已存在的 73.0；其它运营商优先复用当前 com.apple.carrier_<slot>.plist 指向的同名文件
    if (isCBN) {
        for (NSString *p in existing) {
            if ([p.lastPathComponent containsString:@"73.0"]) {
                NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:p];
                if (d.count > 0) { primary = p; baseDict = d; break; }
            }
        }
    } else {
        NSString *s = info[@"slot"];
        NSString *curLink = [kPrefsLinkDir stringByAppendingPathComponent:[NSString stringWithFormat:@"com.apple.carrier_%@.plist", s]];
        char buf[1024];
        ssize_t n = readlink(curLink.fileSystemRepresentation, buf, sizeof(buf) - 1);
        if (n > 0) {
            buf[n] = '\0';
            NSString *curPath = [NSString stringWithUTF8String:buf];
            if ([existing containsObject:curPath]) {
                NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:curPath];
                if (d.count > 0) { primary = curPath; baseDict = d; }
            }
        }
    }

    // 2) 其次复用 Overlay 中版本号最高且字典完整的已有文件
    NSString *newFileName = nil;
    if (!baseDict) {
        NSArray *sortedExisting = [existing sortedArrayUsingComparator:^NSComparisonResult(NSString *a, NSString *b) {
            return [b.lastPathComponent compare:a.lastPathComponent];
        }];
        for (NSString *p in sortedExisting) {
            NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:p];
            if (d.count > 5) {
                baseDict = d;
                newFileName = [p lastPathComponent];
                [self log:@"  使用该运营商现有 Overlay %@ 作为底稿（完整保留原 IMS/APN 等参数）", newFileName];
                break;
            }
        }
    }

    // 3) 若 Overlay 里还没有该运营商文件，从系统对应 bundle 找官方模板
    NSString *bundlePath = info[@"bundlePath"];
    if (!baseDict && bundlePath.length > 0) {
        NSString *hw = [self detectHardwareCode];
        NSArray *bFiles = [NSFileManager.defaultManager contentsOfDirectoryAtPath:bundlePath error:nil] ?: @[];
        // 优先找硬件专属或通用的 device+carrier+ 模板
        NSMutableArray<NSString *> *tmpls = [NSMutableArray array];
        for (NSString *f in bFiles) {
            if ([f hasPrefix:@"device+carrier+"] && [f hasSuffix:@".plist"]) [tmpls addObject:f];
        }
        [tmpls sortUsingSelector:@selector(compare:)];
        for (NSString *f in tmpls) {
            NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:[bundlePath stringByAppendingPathComponent:f]];
            if (d.count > 5) {
                baseDict = d;
                // 用系统模板原文件名规则替换为当前 mccmnc（保持模板自身的版本后缀）
                NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"^(device\\+carrier\\+)[0-9]+(\\+[^+]+\\+.*)$" options:0 error:nil];
                NSString *mapped = [re stringByReplacingMatchesInString:f options:0 range:NSMakeRange(0, f.length) withTemplate:[NSString stringWithFormat:@"$1%@$2", mcc]] ?: f;
                newFileName = mapped;
                [self log:@"  使用系统官方 bundle 模板 %@ 作为底稿", f];
                break;
            }
        }
        if (!baseDict) {
            NSDictionary *cp = [NSDictionary dictionaryWithContentsOfFile:[bundlePath stringByAppendingPathComponent:@"carrier.plist"]];
            if (cp.count > 0) baseDict = cp;
        }
        (void)hw;
    }
    if (!isCBN && !newFileName) {
        newFileName = [NSString stringWithFormat:@"device+carrier+%@+73.0.plist", mcc];
    }
    if (isCBN && !newFileName) {
        newFileName = [NSString stringWithFormat:@"device+carrier+%@+%@+73.0.plist", mcc, [self detectHardwareCode]];
    }
    if (!primary) primary = [kOverlayDir stringByAppendingPathComponent:newFileName];

    if (!baseDict) {
        if (isCBN) baseDict = [self fallbackCBNDictionary];
        else baseDict = @{};
    }

    // 非广电分支：若底稿没有 PRI 两键，尝试从系统 carrier.plist 补齐原生 PRI 声明（绝不跨运营商替换 PRI）
    if (!isCBN && bundlePath.length > 0) {
        NSMutableDictionary *mb = [baseDict mutableCopy];
        if (!mb[@"DerPriFileName"] || !mb[@"DerPriFileVersion"]) {
            NSDictionary *cp = [NSDictionary dictionaryWithContentsOfFile:[bundlePath stringByAppendingPathComponent:@"carrier.plist"]];
            if (!mb[@"DerPriFileName"] && cp[@"DerPriFileName"]) mb[@"DerPriFileName"] = cp[@"DerPriFileName"];
            if (!mb[@"DerPriFileVersion"] && cp[@"DerPriFileVersion"]) mb[@"DerPriFileVersion"] = cp[@"DerPriFileVersion"];
        }
        baseDict = mb;
    }
    return @{@"primary": primary ?: @"", @"dict": baseDict ?: @{}};
}

#pragma mark - hotd0g 与授权准备

- (void)warmHotdogServices {
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        wq_hotdog_probe_service(NULL, NULL);
    });
}

- (BOOL)hotdogCarrierReady {
    return wq_hotdog_has_carrier();
}

- (BOOL)setHotdogCarrierURL:(NSURL *)url {
    if (!url) return NO;
    return wq_hotdog_set_carrier_url(url);
}

// 对 Carrier Bundles 根目录与所有关键目录申请访问授权
- (BOOL)ensureBaseGrants {
    CBNTraceLog(@"ensureBaseGrants enter");
    @try {
        SA_GrantUpTree(kCBRoot);
        CBNTraceLog(@"  SA_GrantUpTree(kCBRoot) done, calling wq_grant(kCBRoot)");
        BOOL okRoot = wq_grant(kCBRoot);
        CBNTraceLog(@"  wq_grant(kCBRoot) => %d", okRoot);
        SA_GrantUpTree(kOverlayDir);
        CBNTraceLog(@"  SA_GrantUpTree(kOverlayDir) done, calling wq_grant(kOverlayDir)");
        BOOL okOv = wq_grant(kOverlayDir);
        CBNTraceLog(@"  wq_grant(kOverlayDir) => %d", okOv);
        for (NSString *d in @[kBundleLinksDir, kCBLibDir, kPrefsLinkDir, kQPEDir]) {
            struct stat st;
            if (SA_Lstat(d, &st)) {
                CBNTraceLog(@"  wq_grant(%@)", d.lastPathComponent);
                wq_grant(d);
            }
        }
        CBNTraceLog(@"ensureBaseGrants exit => %d", (okRoot && okOv));
        return okRoot && okOv;
    } @catch (NSException *ex) {
        CBNTraceLog(@"ensureBaseGrants caught NSException: %@ - %@", ex.name, ex.reason);
        [self log:@"⚠️ 沙盒授权过程捕获异常（已拦截未闪退）：%@", ex.reason ?: @"未知异常"];
        return NO;
    }
}

- (BOOL)ensureSystemAccess {
    CBNTraceLog(@"ensureSystemAccess enter");
    @try {
        if ([self ensureBaseGrants]) return YES;
        CBNTraceLog(@"ensureSystemAccess first pass failed, probing hotdog service");
        wq_hotdog_probe_service(NULL, NULL);
        usleep(500000);
        BOOL r = [self ensureBaseGrants];
        CBNTraceLog(@"ensureSystemAccess second pass => %d", r);
        return r;
    } @catch (NSException *ex) {
        CBNTraceLog(@"ensureSystemAccess caught NSException: %@ - %@", ex.name, ex.reason);
        return NO;
    }
}

#pragma mark - 只读体检

- (NSDictionary *)statusWithSlot:(NSString *)slot {
    return [self statusWithSlot:slot carrierType:nil];
}

- (NSDictionary *)statusWithSystemGrantForSlot:(NSString *)slot {
    return [self statusWithSystemGrantForSlot:slot carrierType:nil];
}

- (NSDictionary *)statusWithSlot:(NSString *)slot carrierType:(NSString *)type {
    @try {
        CBNTraceLog(@"statusWithSlot(%@, %@) start", slot, type ?: @"auto");
        NSDictionary *info = [self carrierInfoForSlot:slot forcedType:type];
        NSString *s = info[@"slot"];
        NSString *cType = info[@"type"] ?: @"unknown";

        NSString *cb = [kBundleLinksDir stringByAppendingPathComponent:[NSString stringWithFormat:@"Carrier%@Bundle.bundle", s]];
        NSString *ob = [kBundleLinksDir stringByAppendingPathComponent:[NSString stringWithFormat:@"Operator%@Bundle.bundle", s]];
        NSString *cp = [kPrefsLinkDir stringByAppendingPathComponent:[NSString stringWithFormat:@"com.apple.carrier_%@.plist", s]];
        NSString *op = [kPrefsLinkDir stringByAppendingPathComponent:[NSString stringWithFormat:@"com.apple.operator_%@.plist", s]];

        NSMutableArray<NSString *> *linkDetails = [NSMutableArray array];
        NSInteger linkOK = 0;
        struct stat st;
        NSArray *targets = @[cb, ob, cp, op];
        NSArray *labels = @[@"CarrierBundle", @"OperatorBundle", @"carrier.plist", @"operator.plist"];
        for (int i = 0; i < 4; i++) {
            NSString *lp = targets[i];
            NSString *t = SA_ReadLink(lp);
            BOOL ok = NO;
            if (t.length > 0) {
                ok = YES;
                if (ok) linkOK++;
            }
            [linkDetails addObject:[NSString stringWithFormat:@"  %@：%@", labels[i], t ?: (SA_Lstat(lp, &st) ? @"普通文件/目录(非软链)" : @"不存在")]];
        }

        NSArray *wDirs = @[kBundleLinksDir, kCBLibDir, kPrefsLinkDir, kOverlayDir];
        NSInteger lockedDirs = 0;
        NSMutableArray<NSString *> *dirLines = [NSMutableArray array];
        for (NSString *d in wDirs) {
            if (stat(d.fileSystemRepresentation, &st) == 0) {
                BOOL isLocked = ((st.st_mode & 0777) == 0555) || (st.st_flags & UF_IMMUT);
                if (isLocked) lockedDirs++;
                [dirLines addObject:[NSString stringWithFormat:@"  %@：权限 %o，防回写锁 %@", d.lastPathComponent, st.st_mode & 07777, isLocked ? @"已开启" : @"未开启"]];
            } else {
                [dirLines addObject:[NSString stringWithFormat:@"  %@：无法读取属性 (errno=%d)", d.lastPathComponent, errno]];
            }
        }

        // 收集真实生效候选 Overlay：优先当前软链解析目标，再补本运营商全部 Overlay 文件
        NSMutableOrderedSet<NSString *> *candSet = [NSMutableOrderedSet orderedSet];
        for (NSString *lp in @[cp, op]) {
            NSString *absT = SA_ResolvedLinkAbsPath(lp);
            if (absT.length && [absT hasSuffix:@".plist"]) [candSet addObject:absT];
        }
        NSString *primaryOv = [self planOverlayTargetsForCarrierInfo:info][@"primary"];
        if (primaryOv.length) [candSet addObject:primaryOv];

        wq_grant(kOverlayDir);
        NSArray *ovFiles = [NSFileManager.defaultManager contentsOfDirectoryAtPath:kOverlayDir error:nil] ?: @[];
        NSArray *mccArr = [self mccmncListForCarrierType:cType];
        for (NSString *m in mccArr) {
            NSString *pfx = [NSString stringWithFormat:@"device+carrier+%@+", m];
            for (NSString *f in ovFiles) {
                if ([f hasPrefix:pfx] && [f hasSuffix:@".plist"]) {
                    [candSet addObject:[kOverlayDir stringByAppendingPathComponent:f]];
                }
            }
        }

        NSString *priAbs = [[self priAbsPathForCarrierType:cType] stringByStandardizingPath] ?: @"";
        NSString *priDirMark = [NSString stringWithFormat:@"/%@/overrides_V53_V54_V57.der.pri", [self priBundleDirNameForCarrierType:cType]];

        BOOL anyOvRead = NO;
        BOOL foundReady = NO;
        NSString *priVer = @"";
        NSString *priName = @"";
        NSString *matchedFile = @"";
        BOOL saOn = NO, vonrOn = NO;
        NSString *effOvPath = primaryOv ?: @"";

        for (NSString *p in candSet.array) {
            NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:p];
            if (![d isKindOfClass:[NSDictionary class]] || d.count == 0) continue;
            anyOvRead = YES;
            NSString *pn = [d[@"DerPriFileName"] isKindOfClass:[NSString class]] ? d[@"DerPriFileName"] : @"";
            NSString *pv = [d[@"DerPriFileVersion"] isKindOfClass:[NSString class]] ? d[@"DerPriFileVersion"] : @"";
            BOOL sa = [d[@"Show5GStandaloneSwitch"] boolValue] || [d[@"Enable5GStandaloneByDefault"] boolValue];

            BOOL priMatch = NO;
            if (pn.length > 0) {
                if ([pn containsString:priDirMark] || ([cType isEqualToString:@"cmcc"] && [pn containsString:@"CMCC5GA.bundle"])) {
                    priMatch = YES;
                } else {
                    NSString *r1 = [[kOverlayDir stringByAppendingPathComponent:pn] stringByStandardizingPath] ?: @"";
                    NSString *r2 = [[kCBLibDir stringByAppendingPathComponent:pn] stringByStandardizingPath] ?: @"";
                    NSString *r3 = [[kPrefsLinkDir stringByAppendingPathComponent:pn] stringByStandardizingPath] ?: @"";
                    if ((priAbs.length && ([r1 isEqualToString:priAbs] || [r2 isEqualToString:priAbs] || [r3 isEqualToString:priAbs]))) {
                        priMatch = YES;
                    }
                }
            }
            if (priMatch) {
                foundReady = YES;
                priVer = pv.length ? pv : kTargetPRIVersion;
                priName = pn;
                matchedFile = p.lastPathComponent;
                saOn = sa;
                vonrOn = [d[@"ShowVoNRSwitch"] boolValue];
                effOvPath = p;
                break;
            } else if (effOvPath.length == 0 || [effOvPath isEqualToString:primaryOv]) {
                // 记录首个软链读到但未匹配的文件详情供报告查看
                priVer = pv.length ? pv : @"系统默认PRI(未单独声明)";
                priName = pn.length ? pn : @"系统默认 PRI";
                saOn = sa;
                vonrOn = [d[@"ShowVoNRSwitch"] boolValue];
                effOvPath = p;
            }
        }

        BOOL ovReadable = anyOvRead;
        BOOL configLooksReady = (ovReadable && foundReady);
        NSString *summary = nil;
        if (configLooksReady) {
            summary = [NSString stringWithFormat:@"%@ 5G/5GA 配置已开启（卡 %@）", info[@"title"], s];
            if (!priVer.length) priVer = @"6.2.162";
        } else if (ovReadable) {
            summary = [NSString stringWithFormat:@"%@ 当前为系统原生配置（卡 %@）", info[@"title"], s];
        } else {
            priVer = @"未读取(需授权)";
            priName = @"未读取(需授权)";
            summary = [NSString stringWithFormat:@"%@ 状态待读取（未获读取权限，未判定为未开启）", info[@"title"]];
        }

        NSMutableString *rep = [NSMutableString string];
        [rep appendFormat:@"══ 状态体检报告 ══\n卡槽：卡 %@\n运营商：%@（主用码 %@，SIM 上报 %@）\nOverlay 是否成功读取：%@\n是否已开启本工具配置：%@\n生效候选文件：%@\n  PRI 版本：%@\n  PRI 路径：%@\n  5G(SA) 相关开关：%@\n  VoNR 开关：%@\n软链存在数（仅供参考）：%ld/4\n防回写目录锁：%ld/4\n",
            s, info[@"title"], info[@"mccmnc"], [(NSString *)info[@"simMCCMNC"] length] ? info[@"simMCCMNC"] : @"未读到",
            ovReadable ? @"是" : @"否（沙盒权限未开，非判定未开启）",
            configLooksReady ? @"是" : (ovReadable ? @"否" : @"未知(未读到)"),
            effOvPath.lastPathComponent ?: @"", priVer, priName, saOn ? @"开" : @"关/未开", vonrOn ? @"开" : @"关/未开",
            (long)linkOK, (long)lockedDirs];
        [rep appendString:@"\n── 软链详情 ──\n"];
        for (NSString *l in linkDetails) [rep appendFormat:@"%@\n", l];
        [rep appendString:@"\n── 目录权限 ──\n"];
        for (NSString *d in dirLines) [rep appendFormat:@"%@\n", d];

        return @{
            @"ok": @(configLooksReady),
            @"ov_readable": @(ovReadable),
            @"grant_ok": @(ovReadable),
            @"carrier_title": info[@"title"] ?: @"未识别运营商",
            @"carrier_type": cType,
            @"mccmnc": info[@"mccmnc"] ?: @"",
            @"sim_mccmnc": info[@"simMCCMNC"] ?: @"",
            @"slot": s,
            @"link_ok": @(linkOK),
            @"pri_version": priVer ?: @"",
            @"matched_file": matchedFile ?: @"",
            @"sa_on": @(saOn),
            @"vonr_on": @(vonrOn),
            @"locked_dirs": @(lockedDirs),
            @"summary": summary,
            @"report_text": rep
        };
    } @catch (NSException *ex) {
        CBNTraceLog(@"statusWithSlot caught NSException: %@", ex.reason);
        return @{
            @"ok": @NO, @"ov_readable": @NO, @"grant_ok": @NO,
            @"summary": [NSString stringWithFormat:@"状态读取异常（已拦截）：%@", ex.reason ?: @""],
            @"report_text": [NSString stringWithFormat:@"读取捕获到异常：\n%@", ex.reason ?: @""]
        };
    }
}

- (NSDictionary *)statusWithSystemGrantForSlot:(NSString *)slot carrierType:(NSString *)type {
    @try {
        CBNTraceLog(@"statusWithSystemGrantForSlot(%@, %@) start", slot, type ?: @"auto");
        if (![self ensureBaseGrants]) {
            NSMutableDictionary *m = [[self statusWithSlot:slot carrierType:type] mutableCopy];
            m[@"grant_ok"] = @NO;
            return m;
        }
        // 提权后再完整读取一遍（此时 Overlay 目录和 CarrierLab 可读）
        return [self statusWithSlot:slot carrierType:type];
    } @catch (NSException *ex) {
        CBNTraceLog(@"statusWithSystemGrantForSlot caught NSException: %@", ex.reason);
        return @{
            @"ok": @NO, @"grant_ok": @NO,
            @"summary": [NSString stringWithFormat:@"授权异常（已拦截）：%@", ex.reason ?: @""],
            @"report_text": [NSString stringWithFormat:@"授权时捕获到异常，已拦截未崩溃：\n%@\n\n%@", ex.reason ?: @"", [ex.callStackSymbols componentsJoinedByString:@"\n"]]
        };
    }
}

#pragma mark - 备份与回滚

- (NSString *)backupsRootDir {
    return [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject stringByAppendingPathComponent:@"CBN5GA_Standalone_v6"];
}

- (BOOL)hasOriginalBackup {
    NSString *m = [[self backupsRootDir] stringByAppendingPathComponent:@"original_baseline/manifest.json"];
    return [NSFileManager.defaultManager fileExistsAtPath:m];
}

// 记录一组路径在修改前的状态
- (BOOL)recordSnapshotForDirs:(NSArray<NSString *> *)dirs
                        links:(NSArray<NSString *> *)links
                     overlays:(NSArray<NSString *> *)overlayPaths
                    extraFiles:(NSArray<NSString *> *)extraFiles
                        backupDir:(NSString *)backupDir {
    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm createDirectoryAtPath:backupDir withIntermediateDirectories:YES attributes:nil error:nil]) return NO;
    NSString *filesDir = [backupDir stringByAppendingPathComponent:@"files"];
    if (![fm createDirectoryAtPath:filesDir withIntermediateDirectories:YES attributes:nil error:nil]) return NO;

    NSMutableDictionary *mDirs = [NSMutableDictionary dictionary];
    for (NSString *d in dirs) {
        struct stat st;
        if (SA_Lstat(d, &st)) {
            mDirs[d] = @{@"existed": @YES, @"mode": @(st.st_mode & 07777), @"flags": @(st.st_flags), @"is_symlink": @(S_ISLNK(st.st_mode))};
        } else {
            mDirs[d] = @{@"existed": @NO};
        }
    }

    NSMutableDictionary *mLinks = [NSMutableDictionary dictionary];
    for (NSString *l in links) {
        struct stat st;
        if (SA_Lstat(l, &st)) {
            if (S_ISLNK(st.st_mode)) {
                mLinks[l] = @{@"existed": @YES, @"kind": @"symlink", @"target": SA_ReadLink(l) ?: @""};
            } else if (S_ISREG(st.st_mode)) {
                NSData *b = [NSData dataWithContentsOfFile:l];
                if (!b) return NO;
                NSString *key = [NSString stringWithFormat:@"link_%lu.bin", (unsigned long)([l hash] & 0xffffffff)];
                if (![b writeToFile:[filesDir stringByAppendingPathComponent:key] atomically:YES]) return NO;
                mLinks[l] = @{@"existed": @YES, @"kind": @"file", @"file": key};
            } else {
                mLinks[l] = @{@"existed": @YES, @"kind": @"other"};
            }
        } else {
            mLinks[l] = @{@"existed": @NO};
        }
    }

    NSMutableDictionary *mOv = [NSMutableDictionary dictionary];
    for (NSString *p in overlayPaths) {
        struct stat st;
        if (SA_Lstat(p, &st) && S_ISREG(st.st_mode)) {
            NSData *b = [NSData dataWithContentsOfFile:p];
            if (b) {
                NSString *key = [[SA_SHA256Hex(b) substringToIndex:24] stringByAppendingString:@".orig"];
                if (![b writeToFile:[filesDir stringByAppendingPathComponent:key] atomically:YES]) return NO;
                mOv[p] = @{@"existed": @YES, @"file": key, @"sha256": SA_SHA256Hex(b)};
            } else {
                return NO;
            }
        } else if (SA_Lstat(p, &st)) {
            return NO; // 非普通文件（例如意外软链）显式中止以防备份不全
        } else {
            mOv[p] = @{@"existed": @NO};
        }
    }

    NSMutableDictionary *mExtra = [NSMutableDictionary dictionary];
    for (NSString *p in extraFiles) {
        struct stat st;
        if (SA_Lstat(p, &st) && S_ISREG(st.st_mode)) {
            NSData *b = [NSData dataWithContentsOfFile:p];
            if (b) {
                NSString *key = [[SA_SHA256Hex(b) substringToIndex:24] stringByAppendingString:@".bin"];
                if (![b writeToFile:[filesDir stringByAppendingPathComponent:key] atomically:YES]) return NO;
                mExtra[p] = @{@"existed": @YES, @"file": key, @"sha256": SA_SHA256Hex(b)};
            } else {
                return NO;
            }
        } else {
            mExtra[p] = @{@"existed": @NO};
        }
    }

    NSDictionary *manifest = @{
        @"version": @6,
        @"date": [[NSDate date] description],
        @"dirs": mDirs,
        @"links": mLinks,
        @"overlays": mOv,
        @"extra_files": mExtra
    };
    NSData *json = [NSJSONSerialization dataWithJSONObject:manifest options:NSJSONWritingPrettyPrinted error:nil];
    if (!json) return NO;
    NSString *mPath = [backupDir stringByAppendingPathComponent:@"manifest.json"];
    if (![json writeToFile:mPath atomically:YES]) return NO;

    // 落盘后抽检所有记录引用的备份文件确实存在
    for (NSDictionary *dict in @[mOv, mExtra]) {
        for (NSString *k in dict) {
            NSDictionary *rec = dict[k];
            if ([rec[@"existed"] boolValue] && rec[@"file"]) {
                if (![fm fileExistsAtPath:[filesDir stringByAppendingPathComponent:rec[@"file"]]]) return NO;
            }
        }
    }
    return YES;
}

// 本次安装过程中新建的所有文件/软链/目录清单保存到 runtime_created.json，便于回滚精确清理
- (void)saveCreatedListToBackupDir:(NSString *)backupDir {
    NSDictionary *d = @{@"files": self.runtimeCreatedFiles ?: @[], @"dirs": self.runtimeCreatedDirs ?: @[]};
    NSData *j = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
    [j writeToFile:[backupDir stringByAppendingPathComponent:@"created.json"] atomically:YES];
}

- (BOOL)restoreOriginalWithError:(NSError **)error {
    return [self restoreLastSnapshotWithError:error];
}

#pragma mark - 一键安装

- (BOOL)installForSlot:(NSString *)slot error:(NSError **)error {
    return [self installForSlot:slot carrierType:nil error:error];
}

- (NSString *)findUsableSystemBundlePathForInfo:(NSDictionary *)info {
    NSString *type = info[@"type"];
    NSString *s = info[@"slot"];
    NSString *bName = info[@"bundleName"] ?: @"";
    NSString *baseSys = @"/System/Library/Carrier Bundles/iPhone";
    wq_grant(baseSys);
    wq_grant(@"/System/Library/Carrier Bundles");

    // 1) 本卡当前 BundleLinks/Carrier<S>Bundle.bundle 软链指向的真实目录优先（最贴合 LockIPCC 现状）
    NSArray *bLinks = @[
        [kBundleLinksDir stringByAppendingPathComponent:[NSString stringWithFormat:@"Carrier%@Bundle.bundle", s]],
        [kBundleLinksDir stringByAppendingPathComponent:[NSString stringWithFormat:@"Operator%@Bundle.bundle", s]]
    ];
    for (NSString *lp in bLinks) {
        NSString *absT = SA_ResolvedLinkAbsPath(lp);
        if (absT.length && [absT hasSuffix:@".bundle"] && SA_ExistsDir(absT)) {
            CBNTraceLog(@"findUsableSystemBundlePath: matched from existing link %@ -> %@", lp.lastPathComponent, absT);
            return absT;
        }
    }

    // 2) 按真实包名匹配（含常见别名）
    NSMutableArray<NSString *> *candNames = [NSMutableArray array];
    if (bName.length) [candNames addObject:bName];
    if ([type isEqualToString:@"cbn"]) [candNames addObjectsFromArray:@[@"CBN_cn.bundle", @"Broadnet_cn.bundle"]];
    if ([type isEqualToString:@"cmcc"]) [candNames addObjectsFromArray:@[@"CMCC_cn.bundle", @"ChinaMobile_cn.bundle"]];
    if ([type isEqualToString:@"unicom"]) [candNames addObjectsFromArray:@[@"Unicom_cn.bundle", @"ChinaUnicom_cn.bundle"]];
    if ([type isEqualToString:@"telecom"]) [candNames addObjectsFromArray:@[@"ChinaTelecom_USIM_cn.bundle", @"ChinaTelecom_cn.bundle"]];
    if ([type isEqualToString:@"singtel"]) [candNames addObject:@"SingTel_sg.bundle"];

    for (NSString *nm in candNames) {
        NSString *p = [baseSys stringByAppendingPathComponent:nm];
        wq_grant(p);
        if (SA_ExistsDir(p)) return p;
    }

    // 3) 遍历系统 Carrier Bundles 目录，按目录名关键词匹配
    NSArray *all = [NSFileManager.defaultManager contentsOfDirectoryAtPath:baseSys error:nil] ?: @[];
    NSArray *kws = nil;
    if ([type isEqualToString:@"cbn"]) kws = @[@"cbn", @"broadnet"];
    else if ([type isEqualToString:@"cmcc"]) kws = @[@"mobile", @"cmcc"];
    else if ([type isEqualToString:@"unicom"]) kws = @[@"unicom"];
    else if ([type isEqualToString:@"telecom"]) kws = @[@"telecom", @"ctcc"];
    else if ([type isEqualToString:@"singtel"]) kws = @[@"singtel"];

    for (NSString *name in all) {
        if (![name hasSuffix:@".bundle"]) continue;
        NSString *low = name.lowercaseString;
        BOOL hit = NO;
        for (NSString *kw in kws) {
            if ([low containsString:kw]) { hit = YES; break; }
        }
        if (hit) {
            NSString *p = [baseSys stringByAppendingPathComponent:name];
            if (SA_ExistsDir(p)) return p;
        }
    }
    return nil;
}

// 将一个普通 Overlay plist 文件原地覆写（只修改传入的 fields 字典中的键，其余原样保留），写后读回校验
- (BOOL)patchOverlayFileInPlace:(NSString *)path fields:(NSDictionary *)fields expectedOrigCount:(NSUInteger *)origCountOut error:(NSError **)error {
    struct stat st;
    if (!SA_Lstat(path, &st)) {
        if (error) *error = SA_MakeError([NSString stringWithFormat:@"目标 Overlay 文件不存在：%@", path.lastPathComponent]);
        return NO;
    }
    if (!S_ISREG(st.st_mode)) {
        if (error) *error = SA_MakeError([NSString stringWithFormat:@"拒绝写入非普通文件（可能为软链）：%@", path.lastPathComponent]);
        return NO;
    }
    NSDictionary *origD = [NSDictionary dictionaryWithContentsOfFile:path];
    if (origD.count == 0) {
        // 目录 0555 下文件本身可读；若读不到先尝试 grant 父目录与文件本身再读一次
        wq_grant([path stringByDeletingLastPathComponent]);
        wq_grant(path);
        origD = [NSDictionary dictionaryWithContentsOfFile:path];
    }
    if (origD.count == 0) {
        if (error) *error = SA_MakeError([NSString stringWithFormat:@"无法读取 Overlay 原配置字典（%@），已中止未改动", path.lastPathComponent]);
        return NO;
    }
    if (origCountOut) *origCountOut = origD.count;

    NSMutableDictionary *md = [origD mutableCopy];
    for (NSString *k in fields) md[k] = fields[k];

    NSData *xmlData = [NSPropertyListSerialization dataWithPropertyList:md format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
    if (!xmlData) {
        if (error) *error = SA_MakeError(@"Overlay plist 序列化为 XML 失败");
        return NO;
    }

    NSString *posixErr = nil;
    wq_grant([path stringByDeletingLastPathComponent]);
    wq_grant(path);
    if (st.st_flags & UF_IMMUT) chflags(path.fileSystemRepresentation, st.st_flags & ~UF_IMMUT);
    BOOL wok = SA_WriteInPlace(path, xmlData, &posixErr);
    if (!wok) {
        // 若因父目录锁或 flags 写失败，临时解锁父目录后再原地覆写一次（写完后续统一恢复 0555 锁）
        NSString *parent = [path stringByDeletingLastPathComponent];
        NSString *tmpE = nil;
        if (SA_PrepareDirWritable(parent, nil, &tmpE)) {
            if (st.st_flags & UF_IMMUT) chflags(path.fileSystemRepresentation, st.st_flags & ~UF_IMMUT);
            wok = SA_WriteInPlace(path, xmlData, &posixErr);
        }
    }
    if (!wok) {
        if (error) *error = SA_MakeError(posixErr ?: [NSString stringWithFormat:@"写入 %@ 失败", path.lastPathComponent]);
        return NO;
    }

    // 对齐已验证要求：权限 0644，属主 mobile(501)（chown 不支持时忽略）
    chmod(path.fileSystemRepresentation, 0644);
    chown(path.fileSystemRepresentation, 501, 501);

    NSDictionary *back = [NSDictionary dictionaryWithContentsOfFile:path];
    if (!back) {
        if (error) *error = SA_MakeError([NSString stringWithFormat:@"写入后读回 %@ 失败", path.lastPathComponent]);
        return NO;
    }
    for (NSString *k in fields) {
        id want = fields[k];
        id got = back[k];
        if (!want || ![got isEqual:want]) {
            if (error) *error = SA_MakeError([NSString stringWithFormat:@"%@ 写入后校验未通过（键 %@ 不匹配）", path.lastPathComponent, k]);
            return NO;
        }
    }
    // 允许新增 fields 内的目标键（官方 74.0.2 Overlay 常原本不含 DerPriFileName/DerPriFileVersion，补写后 50→52 属正常）；
    // 安全护栏：原有非目标键必须全部存在且值完全相等，且不得出现 fields 之外的陌生新增键（比单纯数个数更严格）。
    for (NSString *okKey in origD) {
        if (fields[okKey] != nil) continue;
        id v0 = origD[okKey];
        id v1 = back[okKey];
        if (!v1 || ![v0 isEqual:v1]) {
            if (error) *error = SA_MakeError([NSString stringWithFormat:@"%@ 写入后原有键 %@ 的值改变或丢失，已中止保护", path.lastPathComponent, okKey]);
            return NO;
        }
    }
    for (NSString *bkKey in back) {
        if (!origD[bkKey] && !fields[bkKey]) {
            if (error) *error = SA_MakeError([NSString stringWithFormat:@"%@ 写入后出现非预期新增键 %@，已中止保护", path.lastPathComponent, bkKey]);
            return NO;
        }
    }
    return YES;
}

- (BOOL)installForSlot:(NSString *)slot carrierType:(NSString *)type error:(NSError **)error {
    NSString *preType = [[self carrierInfoForSlot:[self normalizeSlot:slot] forcedType:type] objectForKey:@"type"];
    if (![preType isEqualToString:@"cbn"] && [@[@"cmcc", @"unicom", @"telecom", @"singtel"] containsObject:preType]) {
        return [self installOtherCarrierForSlot:[self normalizeSlot:slot] carrierType:preType error:error];
    }
    NSLock *opLockRef = _opLock;
    [opLockRef lock];
    __attribute__((cleanup(SA_NSUnlockCleanup))) NSLock *autoCleanupLock = opLockRef;
    NSString *s = [self normalizeSlot:slot];

    NSDictionary *info = [self carrierInfoForSlot:s forcedType:type];
    NSString *cType = info[@"type"];
    BOOL isCBN = [cType isEqualToString:@"cbn"];
    NSArray *mccList = info[@"mccmncList"] ?: @[];

    [self reportProgress:0 total:5 title:@"① 检查当前配置与软链状态"];
    [self log:@"══ 开始安装 5G/5GA 配置（目标：卡 %@ · %@ %@） ══", s, info[@"title"], info[@"mccmnc"]];

    if (![@[@"cbn", @"cmcc", @"unicom", @"telecom", @"singtel"] containsObject:cType]) {
        NSString *msg = @"未能确定当前运营商类型，请点第 1 步右侧「手动选择 ▾」指定运营商后再试。";
        [self log:@"❌ 安装中止：%@", msg];
        if (error) *error = SA_MakeError(msg);
        return NO;
    }

    // 确保基础授权已生效（失败先打清楚日志）
    if (![self ensureBaseGrants]) {
        NSString *msg = @"系统目录读写权限未就绪，未改动任何文件。请保持 App 在前台亮屏后重试。";
        [self log:@"❌ 安装中止：%@", msg];
        if (error) *error = SA_MakeErrorCode(1001, msg);
        return NO;
    }

    // 读取本卡 4 条软链当前真实指向并打印（便于诊断，绝不盲改）
    NSString *cBundleLink = [kBundleLinksDir stringByAppendingPathComponent:[NSString stringWithFormat:@"Carrier%@Bundle.bundle", s]];
    NSString *oBundleLink = [kBundleLinksDir stringByAppendingPathComponent:[NSString stringWithFormat:@"Operator%@Bundle.bundle", s]];
    NSString *cPlistLink  = [kPrefsLinkDir stringByAppendingPathComponent:[NSString stringWithFormat:@"com.apple.carrier_%@.plist", s]];
    NSString *oPlistLink  = [kPrefsLinkDir stringByAppendingPathComponent:[NSString stringWithFormat:@"com.apple.operator_%@.plist", s]];

    NSString *t_cb = SA_ReadLink(cBundleLink);
    NSString *t_ob = SA_ReadLink(oBundleLink);
    NSString *t_cp = SA_ReadLink(cPlistLink);
    NSString *t_op = SA_ReadLink(oPlistLink);
    [self log:@"当前卡 %@ 软链现状：", s];
    [self log:@"  CarrierBundle.bundle -> %@", t_cb ?: @"(未建立)"];
    [self log:@"  OperatorBundle.bundle -> %@", t_ob ?: @"(未建立)"];
    [self log:@"  carrier.plist        -> %@", t_cp ?: @"(未建立)"];
    [self log:@"  operator.plist       -> %@", t_op ?: @"(未建立)"];

    NSMutableArray<NSString *> *createdFiles = [NSMutableArray array];
    NSMutableArray<NSString *> *createdDirs = [NSMutableArray array];

    // 收集本运营商已存在的 Overlay 普通文件（73.0、74.0.2 等全部覆盖，符合真机验证方案）
    NSMutableSet *targetSet = [NSMutableSet set];
    NSString *res_cp = SA_ResolvedLinkAbsPath(cPlistLink);
    NSString *res_op = SA_ResolvedLinkAbsPath(oPlistLink);
    struct stat stTmp;
    for (NSString *rp in @[res_cp ?: @"", res_op ?: @""]) {
        if (!rp.length) continue;
        if ([rp hasPrefix:[kOverlayDir stringByAppendingString:@"/"]] && [rp hasSuffix:@".plist"]) {
            if (SA_Lstat(rp, &stTmp) && S_ISREG(stTmp.st_mode)) [targetSet addObject:rp];
        }
    }
    NSArray *ovFiles = [NSFileManager.defaultManager contentsOfDirectoryAtPath:kOverlayDir error:nil] ?: @[];
    for (NSString *f in ovFiles) {
        if (![f hasPrefix:@"device+carrier+"] || ![f hasSuffix:@".plist"]) continue;
        BOOL matchMCC = NO;
        for (NSString *mc in mccList) {
            if ([f hasPrefix:[NSString stringWithFormat:@"device+carrier+%@+", mc]]) { matchMCC = YES; break; }
        }
        if (matchMCC) {
            NSString *fp = [kOverlayDir stringByAppendingPathComponent:f];
            if (SA_Lstat(fp, &stTmp) && S_ISREG(stTmp.st_mode)) [targetSet addObject:fp];
        }
    }

    // 已搭好软链架子判断（任一核心软链已建立即认为有现成架子，绝不重写其指向）
    BOOL hasExistingLinkScaffold = (t_cb.length > 0 || t_ob.length > 0 || t_cp.length > 0 || t_op.length > 0);
    BOOL hasExistingOverlayForCarrier = (targetSet.count > 0);

    if (hasExistingLinkScaffold) {
        [self log:@"检测到本卡已有卡贴/系统软链架子 → 保留全部现有软链指向，不删除、不重写（避免触发 DomainSymlink 校验回退）。"];
    }

    // 非广电保守保护：若既没有本运营商 Overlay、软链也没指向 Overlay，不强行改软链指向系统包，避免跨结构改动风险
    if (!isCBN && targetSet.count == 0) {
        NSString *msg = [NSString stringWithFormat:@"卡 %@（%@）当前直接由系统官方运营商包提供配置，尚未建立 Overlay 配置文件。为避免强行改动卡贴软链造成无服务，本次未对手机做任何改动。\n\n如果你的目标是开启广电 5GA，请将第 1 步切到广电所在卡槽（如「卡槽 2 · 中国广电」）后再点一键开启。", s, info[@"title"]];
        [self log:@"❌ 安装中止（安全保护，未改动手机文件）：%@", msg];
        if (error) *error = SA_MakeError(msg);
        return NO;
    }

    // 准备备份（与原有安全网完全一致：原始基线 + 本次快照）
    [self reportProgress:1 total:5 title:@"② 自动备份当前配置"];
    NSString *root = [self backupsRootDir];
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *baseDir = [root stringByAppendingPathComponent:@"original_baseline"];
    BOOL firstTime = ![fm fileExistsAtPath:[baseDir stringByAppendingPathComponent:@"manifest.json"]];

    NSArray *extraFilesToBackup = isCBN ? [[self bundledAssetsSpec] valueForKey:@"dst"] : @[];
    NSMutableArray *allOverlayBackups = [NSMutableArray arrayWithArray:targetSet.allObjects];
    for (NSString *p in [self existingOverlayPathsForMCCMNCList:mccList]) {
        if (![allOverlayBackups containsObject:p]) [allOverlayBackups addObject:p];
    }
    NSMutableSet *allLinkSet = [NSMutableSet setWithArray:[self linkPathsForSlot:@"1"]];
    [allLinkSet addObjectsFromArray:[self linkPathsForSlot:@"2"]];
    NSMutableArray *dirsToSnap = [NSMutableArray arrayWithArray:@[kCBRoot, kOverlayDir, kBundleLinksDir, kCBLibDir, kPrefsLinkDir, kQPEDir]];
    if (isCBN) [dirsToSnap addObjectsFromArray:@[kCarrierLabDir, kSigDir, kQPEBundleDir]];

    if (firstTime) {
        [self log:@"首次安装：正在保存原始基线备份到 App 沙盒…"];
        if (![self recordSnapshotForDirs:dirsToSnap links:allLinkSet.allObjects overlays:allOverlayBackups extraFiles:extraFilesToBackup backupDir:baseDir]) {
            NSString *msg = @"原始基线备份未能写入 App 沙盒，已中止，手机系统文件未做任何改动。";
            [self log:@"❌ 安装中止：%@", msg];
            if (error) *error = SA_MakeErrorCode(1002, msg);
            return NO;
        }
        [self log:@"✅ 原始基线备份已保存（可随时点「恢复原配置」回滚）。"];
    }
    NSString *ts = [NSString stringWithFormat:@"%f", [NSDate date].timeIntervalSince1970];
    NSString *snapDir = [root stringByAppendingPathComponent:[@"install_" stringByAppendingString:ts]];
    if (![self recordSnapshotForDirs:dirsToSnap links:allLinkSet.allObjects overlays:allOverlayBackups extraFiles:extraFilesToBackup backupDir:snapDir]) {
        NSString *msg = @"本次写入前快照保存失败，已安全中止，手机系统文件未改动。";
        [self log:@"❌ 安装中止：%@", msg];
        if (error) *error = SA_MakeErrorCode(1002, msg);
        return NO;
    }
    [self log:@"✅ 本次写入前快照已保存。"];

    [self reportProgress:2 total:5 title:@"③ 写入官方参数与配置"];
    NSString *posixErr = nil;

    BOOL writeOK = YES;
    NSError *writeErr = nil;

    if (isCBN) {
        // A. 广电专属：写入 4 个官方 6.2.162 PRI 与签名素材（已在位且 SHA256 一致则自动跳过）
        [self log:@"正在核对广电官方 6.2.162 PRI 与签名文件（共 4 项）…"];
        if (!SA_PrepareDirWritable(kCarrierLabDir, createdDirs, &posixErr)) {
            writeOK = NO;
            writeErr = SA_MakeError(posixErr ?: @"CarrierLab 目录准备失败");
        } else if (!SA_PrepareDirWritable(kSigDir, createdDirs, &posixErr)) {
            writeOK = NO;
            writeErr = SA_MakeError(posixErr ?: @"signatures 目录准备失败");
        }

        if (writeOK) {
            for (NSDictionary *spec in [self bundledAssetsSpec]) {
                NSString *srcPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:spec[@"src"]];
                NSData *srcData = [NSData dataWithContentsOfFile:srcPath];
                if (!srcData || ![SA_SHA256Hex(srcData) isEqualToString:spec[@"sha"]]) {
                    writeOK = NO;
                    writeErr = SA_MakeError([NSString stringWithFormat:@"App 内置官方素材校验失败（%@）", spec[@"src"]]);
                    break;
                }
                NSString *dst = spec[@"dst"];
                struct stat stF;
                BOOL dstExistedBefore = (SA_Lstat(dst, &stF) && S_ISREG(stF.st_mode));
                if (dstExistedBefore) {
                    NSData *cur = [NSData dataWithContentsOfFile:dst];
                    if (cur && [SA_SHA256Hex(cur) isEqualToString:spec[@"sha"]]) {
                        [self log:@"  素材已在位且哈希一致，跳过：%@", dst.lastPathComponent];
                        continue;
                    }
                    if (stF.st_flags & UF_IMMUT) chflags(dst.fileSystemRepresentation, stF.st_flags & ~UF_IMMUT);
                }
                if (!SA_WriteInPlace(dst, srcData, &posixErr)) {
                    writeOK = NO;
                    writeErr = SA_MakeError([NSString stringWithFormat:@"官方素材写入失败 %@（%@）", dst.lastPathComponent, posixErr ?: @""]);
                    break;
                }
                chmod(dst.fileSystemRepresentation, 0644);
                if (!dstExistedBefore && ![createdFiles containsObject:dst]) [createdFiles addObject:dst];
                [self log:@"  ✅ 素材写入成功：%@", dst.lastPathComponent];
            }
        }

        // B. 确定 Overlay 目标：优先修改现有所有本运营商 Overlay（73.0 + 74.0.2 等）；纯裸机没有时才生成一个 73.0
        NSMutableArray *targets = [NSMutableArray arrayWithArray:targetSet.allObjects];
        if (writeOK && targets.count == 0) {
            NSString *newName = [NSString stringWithFormat:@"device+carrier+%@+%@+73.0.plist", info[@"mccmnc"] ?: @"46015", [self detectHardwareCode]];
            NSString *newPath = [kOverlayDir stringByAppendingPathComponent:newName];
            [self log:@"Overlay 下暂无本运营商配置，使用内置官方广电 73.0 底稿新建：%@", newName];
            if (!SA_PrepareDirWritable(kOverlayDir, createdDirs, &posixErr)) {
                writeOK = NO;
                writeErr = SA_MakeError([NSString stringWithFormat:@"Overlay 目录解锁失败（%@）", posixErr ?: @""]);
            } else {
                NSDictionary *baseDict = [self planOverlayTargetsForCarrierInfo:info][@"dict"];
                if (![baseDict isKindOfClass:[NSDictionary class]] || baseDict.count < 5) baseDict = [self fallbackCBNDictionary];
                NSMutableDictionary *md = [baseDict mutableCopy];
                md[@"DerPriFileVersion"] = kTargetPRIVersion;
                md[@"DerPriFileName"] = kTargetPRIRelPath;
                NSData *xml = [NSPropertyListSerialization dataWithPropertyList:md format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
                if (!xml || !SA_WriteInPlace(newPath, xml, &posixErr)) {
                    writeOK = NO;
                    writeErr = SA_MakeError([NSString stringWithFormat:@"新建 73.0 Overlay 失败（%@）", posixErr ?: @""]);
                } else {
                    chmod(newPath.fileSystemRepresentation, 0644);
                    chown(newPath.fileSystemRepresentation, 501, 501);
                    [createdFiles addObject:newPath];
                    [targets addObject:newPath];
                }
            }
        }

        // C. 只改两键（DerPriFileVersion、DerPriFileName），其余所有键一律原样保留（对齐 README 第 6 条）
        if (writeOK) {
            [self log:@"开始覆写 Overlay 参数（每个文件只改 DerPriFileVersion 与 DerPriFileName 两键，其余键全部保持原值）："];
            NSDictionary *fieldsCBN = @{@"DerPriFileVersion": kTargetPRIVersion, @"DerPriFileName": kTargetPRIRelPath};
            for (NSString *tp in targets) {
                NSUInteger origCnt = 0;
                NSError *eIn = nil;
                if (![self patchOverlayFileInPlace:tp fields:fieldsCBN expectedOrigCount:&origCnt error:&eIn]) {
                    writeOK = NO;
                    writeErr = eIn;
                    break;
                }
                [self log:@"  ✅ 两键已写入并校验通过：%@（其余全部原参数原样保留）", tp.lastPathComponent];
            }
        }

        // D. 软链处理：已存在的一律不碰；仅对「完全不存在」的软链做最小补齐（全新裸机场景）
        if (writeOK) {
            NSString *sysBundle = [self findUsableSystemBundlePathForInfo:info];
            if (sysBundle) [self log:@"定位到可用系统运营商包：%@", sysBundle];
            else [self log:@"未在系统目录读到独立 CBN_cn.bundle 实体目录（不影响已搭好软链的 Overlay/PRI 生效）。"];

            NSString *mainOvTarget = [targets firstObject];
            for (NSArray *pair in @[@[cBundleLink, sysBundle ?: @""], @[oBundleLink, sysBundle ?: @""], @[cPlistLink, mainOvTarget ?: @""], @[oPlistLink, mainOvTarget ?: @""]]) {
                NSString *lp = pair[0];
                NSString *target = pair[1];
                if (SA_ReadLink(lp).length > 0) continue; // 已有软链：坚决不动！
                struct stat stL;
                if (SA_Lstat(lp, &stL)) continue; // 位置已有实体对象：不碰
                if (target.length == 0) continue; // 无安全目标则不盲建
                NSString *parentDir = [lp stringByDeletingLastPathComponent];
                if (SA_PrepareDirWritable(parentDir, createdDirs, &posixErr)) {
                    if (SA_EnsureSymlink(lp, target, &posixErr)) {
                        if (![createdFiles containsObject:lp]) [createdFiles addObject:lp];
                        [self log:@"  补齐缺失软链：%@ -> %@", lp.lastPathComponent, target.lastPathComponent];
                    } else {
                        [self log:@"  提示：补齐软链 %@ 未成功（%@），已保留其余配置", lp.lastPathComponent, posixErr ?: @""];
                    }
                }
            }
        }
    } else {
        // 非广电：仅对已有 Overlay 开启 5G SA / VoNR 开关，PRI 保持原生，不改软链
        [self log:@"非广电方案：仅在本卡已有的官方 Overlay 上开启「独立 5G（SA）」与「VoNR」开关，沿用系统原生 PRI，不改动软链。"];
        NSDictionary *fields = @{@"Show5GStandaloneSwitch": @YES, @"ShowVoNRSwitch": @YES};
        for (NSString *tp in targetSet) {
            NSUInteger origCnt = 0;
            NSError *eIn = nil;
            if (![self patchOverlayFileInPlace:tp fields:fields expectedOrigCount:&origCnt error:&eIn]) {
                writeOK = NO;
                writeErr = eIn;
                break;
            }
            [self log:@"  ✅ 已开启开关并校验通过：%@（保留其余全部原参数）", tp.lastPathComponent];
        }
    }

    [self reportProgress:4 total:5 title:@"⑤ 保持目录防回写锁"];
    [self log:@"正在确认 4 个工作目录的 0555 防回写锁状态…"];
    for (NSString *d in @[kBundleLinksDir, kCBLibDir, kPrefsLinkDir, kOverlayDir]) {
        SA_ApplyDirMode(d, 0555, YES, nil);
        struct stat stD;
        if (SA_Lstat(d, &stD)) {
            [self log:@"  %@：权限 %o", d.lastPathComponent, stD.st_mode & 07777];
        }
    }

    if (!writeOK) {
        [self log:@"❌ 安装中止：%@，正在自动回滚本次已改动项到写入前快照…", writeErr.localizedDescription ?: @"未知错误"];
        for (NSString *d in @[kBundleLinksDir, kCBLibDir, kPrefsLinkDir, kOverlayDir, kCBRoot, kCarrierLabDir, kSigDir]) {
            SA_PrepareDirWritable(d, nil, nil);
        }
        NSError *rbErrCBN = nil;
        BOOL rbOKCBN = [self restoreFromSnapshotDirUnlocked:snapDir error:&rbErrCBN];
        [self log:@"%@", rbOKCBN ? @"✅ 已自动回滚到本次写入前状态（原软链、原 Overlay 字节与目录权限均已恢复）。" : [NSString stringWithFormat:@"⚠️ 自动回滚提示：%@（请点「恢复原配置」重试）", rbErrCBN.localizedDescription ?: @""]];
        if (error) *error = SA_MakeError([NSString stringWithFormat:@"%@（%@）", writeErr.localizedDescription ?: @"配置写入未完成", rbOKCBN ? @"已自动恢复原状" : @"请点「恢复原配置」手动回滚"]);
        return NO;
    }

    // 保存新建清单并与 original_baseline 合并（供「恢复原配置」精确回滚）
    self.runtimeCreatedFiles = [NSMutableArray arrayWithArray:createdFiles];
    self.runtimeCreatedDirs = [NSMutableArray arrayWithArray:createdDirs];
    [self saveCreatedListToBackupDir:snapDir];
    NSString *oldCreatedPath = [baseDir stringByAppendingPathComponent:@"created.json"];
    NSDictionary *old = nil;
    NSData *ocData = [NSData dataWithContentsOfFile:oldCreatedPath];
    if (ocData) old = [NSJSONSerialization JSONObjectWithData:ocData options:0 error:nil];
    NSMutableSet *fset = [NSMutableSet setWithArray:createdFiles];
    NSMutableSet *dset = [NSMutableSet setWithArray:createdDirs];
    if ([old[@"files"] isKindOfClass:[NSArray class]]) [fset addObjectsFromArray:old[@"files"]];
    if ([old[@"dirs"] isKindOfClass:[NSArray class]]) [dset addObjectsFromArray:old[@"dirs"]];
    NSDictionary *merged = @{@"files": fset.allObjects, @"dirs": dset.allObjects};
    NSData *j = [NSJSONSerialization dataWithJSONObject:merged options:0 error:nil];
    [j writeToFile:oldCreatedPath atomically:YES];

    [snapDir writeToFile:[root stringByAppendingPathComponent:@"last_install_snapshot.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [self reportProgress:5 total:5 title:@"✅ 写入完成，请手动关机再开机"];
    [self log:@"🎉 %@（卡 %@）配置写入完成！软链指向已保留，请【手动关机再开机】使基带重新加载 6.2.162 PRI。", info[@"title"], s];
    return YES;
}
// 将指定运行期新建清单写入快照目录（可选合并到 original_baseline），供失败回滚或日后「恢复原配置」使用
- (void)writeCreatedFiles:(NSArray *)cf dirs:(NSArray *)cd toSnapshotDir:(NSString *)dir mergeWithBaseline:(BOOL)merge {
    NSFileManager *fm = NSFileManager.defaultManager;
    [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    NSDictionary *payload = @{@"files": cf ?: @[], @"dirs": cd ?: @[]};
    NSData *j = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
    [j writeToFile:[dir stringByAppendingPathComponent:@"created.json"] atomically:YES];

    if (merge) {
        NSString *baseDir = [[self backupsRootDir] stringByAppendingPathComponent:@"original_baseline"];
        if ([fm fileExistsAtPath:[baseDir stringByAppendingPathComponent:@"manifest.json"]]) {
            NSString *bp = [baseDir stringByAppendingPathComponent:@"created.json"];
            NSDictionary *old = nil;
            NSData *oc = [NSData dataWithContentsOfFile:bp];
            if (oc) old = [NSJSONSerialization JSONObjectWithData:oc options:0 error:nil];
            NSMutableSet *fs = [NSMutableSet setWithArray:cf ?: @[]];
            NSMutableSet *ds = [NSMutableSet setWithArray:cd ?: @[]];
            if ([old[@"files"] isKindOfClass:[NSArray class]]) [fs addObjectsFromArray:old[@"files"]];
            if ([old[@"dirs"] isKindOfClass:[NSArray class]]) [ds addObjectsFromArray:old[@"dirs"]];
            NSData *mj = [NSJSONSerialization dataWithJSONObject:@{@"files": fs.allObjects, @"dirs": ds.allObjects} options:0 error:nil];
            [mj writeToFile:bp atomically:YES];
        }
    }
}

// 无锁回滚到指定快照目录（支持原有 manifest.json 字典结构；严格区分新建文件与原本存在的文件）
- (BOOL)restoreFromSnapshotDirUnlocked:(NSString *)baseDir error:(NSError **)error {
    NSString *manifestPath = [baseDir stringByAppendingPathComponent:@"manifest.json"];
    NSData *mData = [NSData dataWithContentsOfFile:manifestPath];
    NSDictionary *m = mData ? [NSJSONSerialization JSONObjectWithData:mData options:0 error:nil] : nil;
    if (![m isKindOfClass:[NSDictionary class]]) {
        if (error) *error = SA_MakeErrorCode(1004, @"备份清单损坏，为安全起见未执行任何恢复操作。");
        return NO;
    }
    NSString *filesDir = [baseDir stringByAppendingPathComponent:@"files"];

    // 1. 解锁所有相关目录（包含新建的运营商独立目录）
    NSMutableSet<NSString *> *allDirsToUnlock = [NSMutableSet setWithArray:@[
        kCBRoot, kBundleLinksDir, kCBLibDir, kPrefsLinkDir, kOverlayDir, kQPEDir, kCarrierLabDir, kSigDir, kQPEBundleDir,
        [kCBRoot stringByAppendingPathComponent:@"CMCC5GA.bundle"],
        [kCBRoot stringByAppendingPathComponent:@"CMCC5GA.bundle/signatures"],
        [kCBRoot stringByAppendingPathComponent:@"Unicom5GA.bundle"],
        [kCBRoot stringByAppendingPathComponent:@"Unicom5GA.bundle/signatures"],
        [kCBRoot stringByAppendingPathComponent:@"Telecom5GA.bundle"],
        [kCBRoot stringByAppendingPathComponent:@"Telecom5GA.bundle/signatures"],
        [kCBRoot stringByAppendingPathComponent:@"Singtel5GA.bundle"],
        [kCBRoot stringByAppendingPathComponent:@"Singtel5GA.bundle/signatures"]
    ]];
    if ([m[@"dirs"] isKindOfClass:[NSDictionary class]]) [allDirsToUnlock addObjectsFromArray:[m[@"dirs"] allKeys] ?: @[]];
    for (NSString *d in allDirsToUnlock) {
        if (SA_ExistsDir(d)) SA_PrepareDirWritable(d, nil, nil);
    }

    // 2. 判断某路径在快照里原本是否存在（用于护栏：绝不误删原本存在的文件）
    NSMutableDictionary *mLinks = [m[@"links"] isKindOfClass:[NSDictionary class]] ? m[@"links"] : @{};
    NSMutableDictionary *mOv = [m[@"overlays"] isKindOfClass:[NSDictionary class]] ? m[@"overlays"] : @{};
    NSMutableDictionary *mExtra = [m[@"extra_files"] isKindOfClass:[NSDictionary class]] ? m[@"extra_files"] : @{};

    NSString *cDataPath = [baseDir stringByAppendingPathComponent:@"created.json"];
    NSData *cData = [NSData dataWithContentsOfFile:cDataPath];
    NSDictionary *created = cData ? [NSJSONSerialization JSONObjectWithData:cData options:0 error:nil] : nil;
    NSArray *cFiles = [created[@"files"] isKindOfClass:[NSArray class]] ? created[@"files"] : @[];
    NSArray *cDirs = [created[@"dirs"] isKindOfClass:[NSArray class]] ? created[@"dirs"] : @[];

    NSArray *sortedCF = [cFiles sortedArrayUsingComparator:^NSComparisonResult(NSString *a, NSString *b) {
        return a.length > b.length ? NSOrderedAscending : (a.length < b.length ? NSOrderedDescending : NSOrderedSame);
    }];
    for (NSString *f in sortedCF) {
        if (![f isKindOfClass:[NSString class]] || ![f hasPrefix:[kCBRoot stringByAppendingString:@"/"]]) continue;
        // 护栏：若该路径在快照里原本就存在（links / overlays / extra_files），留给第 3~5 步恢复，绝不在此删除
        if ([mLinks[f][@"existed"] boolValue] || [mOv[f][@"existed"] boolValue] || [mExtra[f][@"existed"] boolValue]) continue;
        struct stat st;
        if (SA_Lstat(f, &st) && !S_ISDIR(st.st_mode)) {
            chflags(f.fileSystemRepresentation, 0);
            unlink(f.fileSystemRepresentation);
        }
    }

    // 3. 恢复软链（原本存在的恢复原指向；原本不存在的若仍在且是软链则删除）
    for (NSString *lp in mLinks) {
        NSDictionary *rec = mLinks[lp];
        SA_PrepareDirWritable([lp stringByDeletingLastPathComponent], nil, nil);
        BOOL existed = [rec[@"existed"] boolValue];
        struct stat st;
        if (!existed) {
            if (SA_Lstat(lp, &st) && S_ISLNK(st.st_mode)) unlink(lp.fileSystemRepresentation);
            continue;
        }
        NSString *kind = rec[@"kind"];
        if ([kind isEqualToString:@"symlink"]) {
            NSString *t = rec[@"target"] ?: @"";
            if (SA_Lstat(lp, &st)) {
                if (S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode)) { [self log:@"  ⚠️ 软链位置被真实目录占用，跳过恢复：%@", lp]; continue; }
                unlink(lp.fileSystemRepresentation);
            }
            symlink(t.fileSystemRepresentation, lp.fileSystemRepresentation);
        } else if ([kind isEqualToString:@"file"]) {
            NSData *b = rec[@"file"] ? [NSData dataWithContentsOfFile:[filesDir stringByAppendingPathComponent:rec[@"file"]]] : nil;
            if (b) {
                if (SA_Lstat(lp, &st) && S_ISLNK(st.st_mode)) unlink(lp.fileSystemRepresentation);
                SA_WriteInPlace(lp, b, nil);
                chmod(lp.fileSystemRepresentation, 0644);
            }
        }
    }

    // 4. 恢复 Overlay 原字节
    for (NSString *op in mOv) {
        NSDictionary *rec = mOv[op];
        SA_PrepareDirWritable([op stringByDeletingLastPathComponent], nil, nil);
        struct stat st;
        if (![rec[@"existed"] boolValue]) {
            if (SA_Lstat(op, &st) && S_ISREG(st.st_mode)) { chflags(op.fileSystemRepresentation, 0); unlink(op.fileSystemRepresentation); }
            continue;
        }
        NSData *b = rec[@"file"] ? [NSData dataWithContentsOfFile:[filesDir stringByAppendingPathComponent:rec[@"file"]]] : nil;
        if (b) {
            if (SA_Lstat(op, &st) && st.st_flags & UF_IMMUT) chflags(op.fileSystemRepresentation, st.st_flags & ~UF_IMMUT);
            if (SA_WriteInPlace(op, b, nil)) {
                chmod(op.fileSystemRepresentation, 0644);
                chown(op.fileSystemRepresentation, 501, 501);
            }
        }
    }

    // 5. 恢复官方 PRI/签名素材原字节（extra_files 只动普通文件）
    for (NSString *fp in mExtra) {
        NSDictionary *rec = mExtra[fp];
        SA_PrepareDirWritable([fp stringByDeletingLastPathComponent], nil, nil);
        struct stat st;
        if ([rec[@"existed"] boolValue] && rec[@"file"]) {
            NSData *b = [NSData dataWithContentsOfFile:[filesDir stringByAppendingPathComponent:rec[@"file"]]];
            if (b) {
                if (SA_Lstat(fp, &st) && st.st_flags & UF_IMMUT) chflags(fp.fileSystemRepresentation, st.st_flags & ~UF_IMMUT);
                SA_WriteInPlace(fp, b, nil);
                chmod(fp.fileSystemRepresentation, 0644);
            }
        } else if (![rec[@"existed"] boolValue]) {
            if (SA_Lstat(fp, &st) && S_ISREG(st.st_mode)) { chflags(fp.fileSystemRepresentation, 0); unlink(fp.fileSystemRepresentation); }
        }
    }

    // 6. 恢复新建目录清理（先深后浅 rmdir，仅删空目录）并恢复所有原目录的 mode 与完整 flags
    NSMutableArray *allNewDirs = [NSMutableArray arrayWithArray:cDirs];
    if ([m[@"dirs"] isKindOfClass:[NSDictionary class]]) {
        for (NSString *d in m[@"dirs"]) if (![m[@"dirs"][d][@"existed"] boolValue] && ![allNewDirs containsObject:d]) [allNewDirs addObject:d];
    }
    NSArray *sortedND = [allNewDirs sortedArrayUsingComparator:^NSComparisonResult(NSString *a, NSString *b) {
        return a.length > b.length ? NSOrderedAscending : (a.length < b.length ? NSOrderedDescending : NSOrderedSame);
    }];
    for (NSString *d in sortedND) {
        if (![d isKindOfClass:[NSString class]] || ![d hasPrefix:[kCBRoot stringByAppendingString:@"/"]]) continue;
        struct stat st;
        if (SA_Lstat(d, &st) && S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode)) {
            chflags(d.fileSystemRepresentation, 0);
            chmod(d.fileSystemRepresentation, 0755);
            rmdir(d.fileSystemRepresentation); // 非空目录 rmdir 自动失败保留，绝不 rm -rf
        }
    }

    NSDictionary *mDirs = [m[@"dirs"] isKindOfClass:[NSDictionary class]] ? m[@"dirs"] : @{};
    NSArray *sortedRestoreDirs = [[mDirs allKeys] sortedArrayUsingComparator:^NSComparisonResult(NSString *a, NSString *b) {
        // 先恢复子目录（深），最后恢复父目录（浅），防止父目录先锁成 0555+uchg 后影响子目录
        return a.length > b.length ? NSOrderedAscending : (a.length < b.length ? NSOrderedDescending : NSOrderedSame);
    }];
    for (NSString *d in sortedRestoreDirs) {
        NSDictionary *rec = mDirs[d];
        if (![rec[@"existed"] boolValue]) continue;
        if (!SA_ExistsDir(d)) continue;
        SA_PrepareDirWritable(d, nil, nil);
        mode_t mode = (mode_t)[rec[@"mode"] unsignedIntValue];
        unsigned int flags = (unsigned int)[rec[@"flags"] unsignedIntValue];
        chflags(d.fileSystemRepresentation, 0);
        chmod(d.fileSystemRepresentation, mode);
        chflags(d.fileSystemRepresentation, flags);
        // 若系统拒绝了部分 flags，先解除锁定再重设 mode，最后统一置回目标 flags
        struct stat st2;
        if (SA_Lstat(d, &st2)) {
            unsigned int wantFlags = (st2.st_flags & ~UF_IMMUT) | (flags & UF_IMMUT);
            chflags(d.fileSystemRepresentation, st2.st_flags & ~UF_IMMUT);
            chmod(d.fileSystemRepresentation, mode);
            chflags(d.fileSystemRepresentation, wantFlags);
        }
    }
    return YES;
}

- (BOOL)restoreLastSnapshotWithError:(NSError **)error {
    NSLock *opLockRef = _opLock;
    [opLockRef lock];
    @try {
        if (![self ensureBaseGrants]) {
            if (error) *error = SA_MakeErrorCode(1001, @"系统目录沙盒授权未就绪");
            return NO;
        }
        NSString *root = [self backupsRootDir];
        NSString *dirToUse = nil;

        NSString *lastP = [root stringByAppendingPathComponent:@"last_install_snapshot.txt"];
        NSString *lastDir = [[[NSString alloc] initWithContentsOfFile:lastP encoding:NSUTF8StringEncoding error:nil] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (lastDir.length && [[NSFileManager defaultManager] fileExistsAtPath:[lastDir stringByAppendingPathComponent:@"manifest.json"]]) {
            dirToUse = lastDir;
        } else {
            NSArray *sub = [NSFileManager.defaultManager contentsOfDirectoryAtPath:root error:nil] ?: @[];
            NSArray *sorted = [sub sortedArrayUsingSelector:@selector(compare:)];
            for (NSString *name in [sorted reverseObjectEnumerator]) {
                if (![name hasPrefix:@"install_"]) continue;
                NSString *mp = [[root stringByAppendingPathComponent:name] stringByAppendingPathComponent:@"manifest.json"];
                if ([NSFileManager.defaultManager fileExistsAtPath:mp]) { dirToUse = [root stringByAppendingPathComponent:name]; break; }
            }
        }
        if (!dirToUse) dirToUse = [root stringByAppendingPathComponent:@"original_baseline"];
        if (![[NSFileManager defaultManager] fileExistsAtPath:[dirToUse stringByAppendingPathComponent:@"manifest.json"]]) {
            if (error) *error = SA_MakeErrorCode(1003, @"未找到本工具保存的安装前备份（本工具尚未成功执行过安装）。");
            return NO;
        }
        [self log:@"══ 开始回滚最近一次写入前快照：%@ ══", dirToUse.lastPathComponent];
        BOOL ok = [self restoreFromSnapshotDirUnlocked:dirToUse error:error];
        if (ok) [self log:@"✅ 回滚完成，已按快照恢复原文件、原软链与目录权限/锁状态。请手动关机再开机生效。"];
        else [self log:@"❌ 回滚未完成：%@", error ? (*error).localizedDescription : @"未知"];
        return ok;
    } @finally {
        [opLockRef unlock];
    }
}

// 单卡隔离恢复（v1.3.2）：只还原本卡的 4 条软链（不含共享的 CarrierDefault.bundle）、本运营商 Overlay 与本运营商 PRI 素材，
// 严格不触碰另一张卡的软链与配置内容。合并各历史快照里属于本卡/本运营商的最早写入前记录，再复用统一回滚器精确还原。
- (BOOL)restoreForSlot:(NSString *)slot carrierType:(NSString *)type error:(NSError **)error {
    NSLock *opLockRef = _opLock;
    [opLockRef lock];
    @try {
        NSString *s = [self normalizeSlot:slot];
        NSString *otherS = [s isEqualToString:@"1"] ? @"2" : @"1";
        NSDictionary *info = [self carrierInfoForSlot:s forcedType:type];
        NSString *cType = info[@"type"];
        [self log:@"══ 开始恢复卡 %@（%@）原生配置（单卡隔离恢复，不影响另一张卡）══", s, info[@"title"]];

        if (![self ensureBaseGrants]) {
            if (error) *error = SA_MakeErrorCode(1001, @"系统目录沙盒授权未就绪，未执行恢复。");
            return NO;
        }

        NSArray *myLinksAll = [self linkPathsForSlot:s];
        NSArray *myLinks = [myLinksAll subarrayWithRange:NSMakeRange(0, 4)];
        NSMutableSet *linkWhitelist = [NSMutableSet setWithArray:myLinks];

        // 另一张卡当前软链引用的目标文件（绝不触碰）
        NSMutableSet *otherRefs = [NSMutableSet set];
        for (NSString *lp in [self linkPathsForSlot:otherS]) {
            NSString *absT = SA_ResolvedLinkAbsPath(lp);
            if (absT.length) [otherRefs addObject:absT];
        }

        // 本运营商 Overlay 白名单（排除另一张卡正在引用的文件）
        NSArray *mccList = [self mccmncListForCarrierType:cType];
        NSMutableSet *ovWhitelist = [NSMutableSet set];
        wq_grant(kOverlayDir);
        for (NSString *p in [self existingOverlayPathsForMCCMNCList:mccList]) {
            if (![otherRefs containsObject:p]) [ovWhitelist addObject:p];
        }
        for (NSString *lp in @[myLinks[2], myLinks[3]]) {
            NSString *absT = SA_ResolvedLinkAbsPath(lp);
            if (absT.length && [absT hasPrefix:[kOverlayDir stringByAppendingString:@"/"]] && [absT hasSuffix:@".plist"] && ![otherRefs containsObject:absT]) {
                [ovWhitelist addObject:absT];
            }
        }

        // 本运营商独立 PRI/签名素材白名单
        NSArray *spec = [self bundledAssetsSpecForCarrierType:cType];
        NSMutableSet *extraWhitelist = [NSMutableSet set];
        for (NSDictionary *sp in spec) if (sp[@"dst"]) [extraWhitelist addObject:sp[@"dst"]];

        NSString *root = [self backupsRootDir];
        NSFileManager *fm = NSFileManager.defaultManager;
        NSMutableArray<NSString *> *candidates = [NSMutableArray array];

        // 历史快照按时间从旧到新排列：越早的快照里记录的是越接近原生未改动的状态，每个路径只取首次出现的写入前记录
        NSString *baseline = [root stringByAppendingPathComponent:@"original_baseline"];
        if ([fm fileExistsAtPath:[baseline stringByAppendingPathComponent:@"manifest.json"]]) [candidates addObject:baseline];

        NSArray *subs = [fm contentsOfDirectoryAtPath:root error:nil] ?: @[];
        NSMutableArray *instDirs = [NSMutableArray array];
        for (NSString *n in subs) {
            if ([n hasPrefix:@"install_"]) {
                NSString *p = [root stringByAppendingPathComponent:n];
                if ([fm fileExistsAtPath:[p stringByAppendingPathComponent:@"manifest.json"]]) [instDirs addObject:p];
            }
        }
        [instDirs sortUsingSelector:@selector(compare:)];
        [candidates addObjectsFromArray:instDirs];

        NSMutableDictionary *mergedLinks = [NSMutableDictionary dictionary];
        NSMutableDictionary *mergedOv = [NSMutableDictionary dictionary];
        NSMutableDictionary *mergedExtra = [NSMutableDictionary dictionary];
        NSMutableDictionary *srcFilesDirOf = [NSMutableDictionary dictionary]; // key -> 备份 .orig 所在源快照 files 目录
        NSMutableDictionary *mDirs = [NSMutableDictionary dictionary];
        BOOL publicDirsCaptured = NO;

        for (NSString *dirPath in candidates) {
            NSData *md = [NSData dataWithContentsOfFile:[dirPath stringByAppendingPathComponent:@"manifest.json"]];
            NSDictionary *m = md ? [NSJSONSerialization JSONObjectWithData:md options:0 error:nil] : nil;
            if (![m isKindOfClass:[NSDictionary class]]) continue;
            NSString *filesDir = [dirPath stringByAppendingPathComponent:@"files"];

            NSDictionary *mL = [m[@"links"] isKindOfClass:[NSDictionary class]] ? m[@"links"] : @{};
            for (NSString *k in mL) {
                if (![linkWhitelist containsObject:k] || mergedLinks[k]) continue;
                mergedLinks[k] = mL[k];
                srcFilesDirOf[k] = filesDir;
            }

            NSDictionary *mO = [m[@"overlays"] isKindOfClass:[NSDictionary class]] ? m[@"overlays"] : @{};
            for (NSString *k in mO) {
                if (![ovWhitelist containsObject:k] || mergedOv[k]) continue;
                mergedOv[k] = mO[k];
                srcFilesDirOf[k] = filesDir;
            }

            NSDictionary *mE = [m[@"extra_files"] isKindOfClass:[NSDictionary class]] ? m[@"extra_files"] : @{};
            for (NSString *k in mE) {
                if (![extraWhitelist containsObject:k] || mergedExtra[k]) continue;
                mergedExtra[k] = mE[k];
                srcFilesDirOf[k] = filesDir;
            }

            // 公共目录原始权限只取一次（优先 original_baseline）：用于解除目录防回写锁、恢复原生权限
            if (!publicDirsCaptured && [m[@"dirs"] isKindOfClass:[NSDictionary class]]) {
                NSDictionary *mdirs = m[@"dirs"];
                for (NSString *d in @[kCBRoot, kBundleLinksDir, kCBLibDir, kPrefsLinkDir, kOverlayDir, kQPEDir]) {
                    if (mdirs[d] && [mdirs[d][@"existed"] boolValue]) mDirs[d] = mdirs[d];
                }
                if (mDirs.count > 0) publicDirsCaptured = YES;
            }
        }

        // 白名单内当前真实存在但任何快照都没记录过的 Overlay / 素材文件，视为本工具新建项，恢复时精确清理
        for (NSString *p in ovWhitelist) {
            if (!mergedOv[p] && SA_ExistsDir(p) == NO) {
                struct stat st;
                if (SA_Lstat(p, &st) && S_ISREG(st.st_mode)) mergedOv[p] = @{@"existed": @NO};
            }
        }
        for (NSString *p in extraWhitelist) {
            if (!mergedExtra[p]) {
                struct stat st;
                if (SA_Lstat(p, &st) && S_ISREG(st.st_mode)) mergedExtra[p] = @{@"existed": @NO};
            }
        }

        // 若完全没有任何属于本卡/本运营商的快照记录，则不做盲删，安全中止提示用户
        if (mergedLinks.count == 0 && mergedOv.count == 0) {
            if (error) *error = SA_MakeError([NSString stringWithFormat:@"未找到卡 %@（%@）对应的安装前备份记录，为保护手机原配置已取消恢复（未做任何改动）。", s, info[@"title"]]);
            return NO;
        }

        // 在临时目录组装过滤后的 manifest，备份原字节复制到 tmp/files 后复用已验证的回滚函数
        NSString *tmpDir = [root stringByAppendingPathComponent:[NSString stringWithFormat:@"_scoped_restore_%d_%u", getpid(), arc4random()]];
        NSString *tmpFiles = [tmpDir stringByAppendingPathComponent:@"files"];
        [fm removeItemAtPath:tmpDir error:nil];
        if (![fm createDirectoryAtPath:tmpFiles withIntermediateDirectories:YES attributes:nil error:nil]) {
            if (error) *error = SA_MakeError(@"无法创建恢复临时目录。");
            return NO;
        }

        BOOL copyOK = YES;
        for (NSDictionary *dict in @[mergedLinks, mergedOv, mergedExtra]) {
            for (NSString *k in dict) {
                NSDictionary *rec = dict[k];
                if ([rec[@"existed"] boolValue] && rec[@"file"]) {
                    NSString *srcF = [srcFilesDirOf[k] stringByAppendingPathComponent:rec[@"file"]];
                    NSData *b = [NSData dataWithContentsOfFile:srcF];
                    if (!b.length) { copyOK = NO; [self log:@"  ❌ 备份原文件缺失：%@", srcF]; break; }
                    if (![b writeToFile:[tmpFiles stringByAppendingPathComponent:rec[@"file"]] atomically:YES]) { copyOK = NO; break; }
                }
            }
            if (!copyOK) break;
        }

        if (copyOK) {
            NSDictionary *manifest = @{
                @"version": @6,
                @"date": [[NSDate date] description],
                @"dirs": mDirs,
                @"links": mergedLinks,
                @"overlays": mergedOv,
                @"extra_files": mergedExtra
            };
            NSData *mj = [NSJSONSerialization dataWithJSONObject:manifest options:NSJSONWritingPrettyPrinted error:nil];
            if (!mj || ![mj writeToFile:[tmpDir stringByAppendingPathComponent:@"manifest.json"] atomically:YES]) copyOK = NO;
        }

        if (!copyOK) {
            [fm removeItemAtPath:tmpDir error:nil];
            if (error) *error = SA_MakeError(@"备份原字节校验或临时组装失败，已安全中止，未执行恢复。");
            return NO;
        }

        [self log:@"  本次隔离恢复范围：本卡软链 %lu 条，本运营商 Overlay %lu 个，PRI 素材 %lu 个；另一张卡软链与配置不动。",
            (unsigned long)mergedLinks.count, (unsigned long)mergedOv.count, (unsigned long)mergedExtra.count];

        NSError *rbErr = nil;
        BOOL ok = [self restoreFromSnapshotDirUnlocked:tmpDir error:&rbErr];
        [fm removeItemAtPath:tmpDir error:nil];

        if (ok) {
            [self log:@"✅ 卡 %@（%@）已恢复原配置：软链与 Overlay 已回滚到最早写入前状态。另一张卡配置内容未改动（公共目录写入权限已恢复原生）。请【手动关机再开机】生效。", s, info[@"title"]];
            return YES;
        } else {
            if (error) *error = rbErr ?: SA_MakeError(@"回滚执行未完全成功，请查看运行日志。");
            return NO;
        }
    } @finally {
        [opLockRef unlock];
    }
}

// 各运营商使用独立素材目录；广电沿用已验证的 CarrierLab.bundle。
- (NSArray<NSDictionary *> *)bundledAssetsSpecForCarrierType:(NSString *)type {
    if ([type isEqualToString:@"cbn"] || type.length == 0) return [self bundledAssetsSpec];
    NSString *dir = [kCBRoot stringByAppendingPathComponent:[self priBundleDirNameForCarrierType:type]];
    NSString *sig = [dir stringByAppendingPathComponent:@"signatures"];
    if ([type isEqualToString:@"cmcc"]) {
        return @[
            @{@"src": @"cmcc_bundle_carrier.plist", @"dst": [dir stringByAppendingPathComponent:@"carrier.plist"], @"sha": @"db7a12c50c3044d3830aa1309b3290fd520d325950a20f4ef6f1b32360d5950f"},
            @{@"src": @"cmcc_bundle_info.plist", @"dst": [dir stringByAppendingPathComponent:@"Info.plist"], @"sha": @"079d770bc7b2681bd4cb0936943059036234ad73f80915e5bada5746ffaf3dc0"},
            @{@"src": @"cmcc_bundle_root_override.plist", @"dst": [dir stringByAppendingPathComponent:@"overrides_V53_V54_V57.plist"], @"sha": @"5a61c5cee6feda16f33fb074d302adf2980a19b86cdc5a044945a0ef0eaeade6"},
            @{@"src": @"cmcc_pri.der.pri", @"dst": [dir stringByAppendingPathComponent:@"overrides_V53_V54_V57.der.pri"], @"sha": @"96809ec751f10f285efde96d8a0dc4196e63ac620345acc27b6b6e744caf55bc"},
            @{@"src": @"cmcc_sig_common.plist", @"dst": [sig stringByAppendingPathComponent:@"common.plist"], @"sha": @"7f0febb183e3bca93169700e4aa541e7a82f4f3fd64966b900b0945a790bd7d3"},
            @{@"src": @"cmcc_sig_override.plist", @"dst": [sig stringByAppendingPathComponent:@"overrides_V53_V54_V57.plist"], @"sha": @"5b548d1697ed05088692022f0f53b683709f0940c36af1f1a30485c645559ba7"},
            @{@"src": @"cmcc_sig_override.plist", @"dst": [sig stringByAppendingPathComponent:@"overrides_V64AP.plist"], @"sha": @"5b548d1697ed05088692022f0f53b683709f0940c36af1f1a30485c645559ba7"}
        ];
    }
    if ([type isEqualToString:@"unicom"]) {
        return @[
            @{@"src": @"unicom_bundle_carrier.plist", @"dst": [dir stringByAppendingPathComponent:@"carrier.plist"], @"sha": @"e37359f8f4ad5897d88652f339ae942b1d798a3d6b6199a443132e819a6bbd90"},
            @{@"src": @"unicom_bundle_info.plist", @"dst": [dir stringByAppendingPathComponent:@"Info.plist"], @"sha": @"ddbfcabe01a33d0841c27d8490c0bdc6809f0c568661e75ff10b5f8acd4fff33"},
            @{@"src": @"unicom_bundle_root_override.plist", @"dst": [dir stringByAppendingPathComponent:@"overrides_V53_V54_V57.plist"], @"sha": @"b26cd11c8247d356baeee8e9207eed1792aadc9ba06d75517e89f0f16d8fc04f"},
            @{@"src": @"unicom_pri.der.pri", @"dst": [dir stringByAppendingPathComponent:@"overrides_V53_V54_V57.der.pri"], @"sha": @"e6616fef9639f626bed1f787551909271a942def1047486206e493e35d83c98c"},
            @{@"src": @"unicom_sig_common.plist", @"dst": [sig stringByAppendingPathComponent:@"common.plist"], @"sha": @"e551a1b617b8be60e5b8cf3df949bc93066792c6d43aaa6cb3ad8aa6134405d5"},
            @{@"src": @"unicom_sig_override.plist", @"dst": [sig stringByAppendingPathComponent:@"overrides_V53_V54_V57.plist"], @"sha": @"0634ca104c40562a2aca41df4393998c7ad45a214f5332a1c801395f5d03f3b6"},
            @{@"src": @"unicom_sig_override.plist", @"dst": [sig stringByAppendingPathComponent:@"overrides_V64AP.plist"], @"sha": @"0634ca104c40562a2aca41df4393998c7ad45a214f5332a1c801395f5d03f3b6"}
        ];
    }
    if ([type isEqualToString:@"telecom"]) {
        return @[
            @{@"src": @"telecom_bundle_carrier.plist", @"dst": [dir stringByAppendingPathComponent:@"carrier.plist"], @"sha": @"cf13d1e62d7ba1ca18274b533c005d7382de8f8af7ba6491f58ef20e3ccd27be"},
            @{@"src": @"telecom_bundle_info.plist", @"dst": [dir stringByAppendingPathComponent:@"Info.plist"], @"sha": @"eaa165807e3a7825305a0eb4d6823f1fd2893f2cc4485b3f97db28f47290488c"},
            @{@"src": @"telecom_bundle_root_override.plist", @"dst": [dir stringByAppendingPathComponent:@"overrides_V53_V54_V57.plist"], @"sha": @"b9c90bdddb9811d1ee7eed8844f2bfec8657c2398ca4b0889b7d034492c098d5"},
            @{@"src": @"telecom_pri.der.pri", @"dst": [dir stringByAppendingPathComponent:@"overrides_V53_V54_V57.der.pri"], @"sha": @"d0cfab57722bdd415f9f3c131255aed1c853fd0cb0827b1547dcb8ea68c75b72"},
            @{@"src": @"telecom_sig_common.plist", @"dst": [sig stringByAppendingPathComponent:@"common.plist"], @"sha": @"da94d2e0add29ad65ce0f93aab2bc205b5ac95eb9ff2ee1446c724042dbe1db8"},
            @{@"src": @"telecom_sig_override.plist", @"dst": [sig stringByAppendingPathComponent:@"overrides_V53_V54_V57.plist"], @"sha": @"bc45c382f9140f59308f058654cdaf75920d040c871feea0376fe761a41647d2"},
            @{@"src": @"telecom_sig_override.plist", @"dst": [sig stringByAppendingPathComponent:@"overrides_V64AP.plist"], @"sha": @"bc45c382f9140f59308f058654cdaf75920d040c871feea0376fe761a41647d2"},
            @{@"src": @"telecom_bundle_eri.plist", @"dst": [dir stringByAppendingPathComponent:@"ERI.plist"], @"sha": @"9c16d5b6967baaa7b51e1db154696b8a8445e5030141e2e7a77ac0fbb3e11215"},
            @{@"src": @"telecom_bundle_loctable.plist", @"dst": [dir stringByAppendingPathComponent:@"carrier.loctable"], @"sha": @"c61fced171019ccc3a2320559dac18e6328d18c192a1a023d584785ff0437372"}
        ];
    }
    if ([type isEqualToString:@"singtel"]) {
        return @[
            @{@"src": @"singtel_bundle_carrier.plist", @"dst": [dir stringByAppendingPathComponent:@"carrier.plist"], @"sha": @"cd78f6b7c0d5c3f6b72a100371b9402627815a533a341e7ca4b139d5e0178980"},
            @{@"src": @"singtel_bundle_info.plist", @"dst": [dir stringByAppendingPathComponent:@"Info.plist"], @"sha": @"6f9b26d55caae4a171b18b9971d87dae971540369f97e96d303112e6ebafd44d"},
            @{@"src": @"singtel_bundle_root_override.plist", @"dst": [dir stringByAppendingPathComponent:@"overrides_V53_V54_V57.plist"], @"sha": @"4e2ed719d335356e3d5e0dd83f5ab79ecc9c082a3daeb21157d595a4d3d9c881"},
            @{@"src": @"singtel_pri.der.pri", @"dst": [dir stringByAppendingPathComponent:@"overrides_V53_V54_V57.der.pri"], @"sha": @"7e0c1d8276aeda3b5383c98ef6f12fc39bd287592db5e970966fbf37bc2d70c5"},
            @{@"src": @"singtel_sig_common.plist", @"dst": [sig stringByAppendingPathComponent:@"common.plist"], @"sha": @"7e1b99fa32682efeaa6a52ade4f5157f9610faddf66de11141e100618b344258"},
            @{@"src": @"singtel_sig_override.plist", @"dst": [sig stringByAppendingPathComponent:@"overrides_V53_V54_V57.plist"], @"sha": @"ca6523d67bdf5dfdd7fecc13f6e51c12438ba03fbc8446ce8cb777a78bd8c9e9"},
            @{@"src": @"singtel_sig_override.plist", @"dst": [sig stringByAppendingPathComponent:@"overrides_V64AP.plist"], @"sha": @"ca6523d67bdf5dfdd7fecc13f6e51c12438ba03fbc8446ce8cb777a78bd8c9e9"}
        ];
    }
    return @[];
}

- (NSDictionary *)officialBaseDictForCarrierType:(NSString *)type {
    NSString *key = ([type isEqualToString:@"cbn"] || type.length == 0) ? @"cbn" : type;
    NSString *p = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:[NSString stringWithFormat:@"%@_official_base.plist", key]];
    NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:p];
    return ([d isKindOfClass:[NSDictionary class]] && d.count > 5) ? d : nil;
}

// 安全创建/替换软链：拒绝删除任何非软链实体；优先临时软链 + rename 原子替换，失败再退回 SA_EnsureSymlink
static BOOL SA_SafeSymlink(NSString *linkPath, NSString *targetPath, NSString **errOut) {
    struct stat st;
    if (SA_Lstat(linkPath, &st) && !S_ISLNK(st.st_mode)) {
        if (errOut) *errOut = [NSString stringWithFormat:@"软链位置存在实体文件/目录（非软链），拒绝覆盖：%@", linkPath];
        return NO;
    }
    NSString *cur = SA_ReadLink(linkPath);
    if (cur && [cur isEqualToString:targetPath]) return YES;

    NSString *dir = [linkPath stringByDeletingLastPathComponent];
    NSString *tmp = [dir stringByAppendingPathComponent:[NSString stringWithFormat:@".sa_lnk_%d_%u", getpid(), arc4random()]];
    unlink(tmp.fileSystemRepresentation);
    if (symlink(targetPath.fileSystemRepresentation, tmp.fileSystemRepresentation) == 0) {
        if (rename(tmp.fileSystemRepresentation, linkPath.fileSystemRepresentation) == 0) {
            NSString *now = SA_ReadLink(linkPath);
            if (now && [now isEqualToString:targetPath]) return YES;
        }
        unlink(tmp.fileSystemRepresentation);
    }
    return SA_EnsureSymlink(linkPath, targetPath, errOut);
}

// 非广电（移动/联通/电信/Singtel）专属 5G/5GA 安装（v1.3.3 官方底稿流程，按运营商资源分别适配）：
// 中国运营商以官方 74.0.2 底稿恢复 Overlay；Singtel 使用 74.0 carrier 与 V53 override 的合并底稿。
// 1) 各运营商保持自己的官方 IMS/APN 参数与原始 5G 开关；
// 2) 仅将 DerPriFileVersion 与 DerPriFileName 指向各自的官方 PRI 素材；
// 3) CarrierBundle/OperatorBundle 软链若被误改到自建目录，一律恢复回系统原生官方 bundle；已有 plist 软链坚决不动。
- (BOOL)installOtherCarrierForSlot:(NSString *)s carrierType:(NSString *)cType error:(NSError **)error {
    NSLock *opLockRef = _opLock;
    if (![opLockRef tryLock]) {
        if (error) *error = SA_MakeError(@"已有另一个写入或恢复操作正在进行中，请稍候再试。");
        return NO;
    }
    @try {
        NSDictionary *info = [self carrierInfoForSlot:s forcedType:cType];
        NSArray *spec = [self bundledAssetsSpecForCarrierType:cType];
        [self log:@"══ 开始写入 %@（卡 %@）5G/5GA 专属方案（v1.3.3 官方底稿+PLMN适配版）══", info[@"title"], s];

        if (![@[@"cmcc", @"unicom", @"telecom", @"singtel"] containsObject:cType] || spec.count == 0) {
            if (error) *error = SA_MakeError([NSString stringWithFormat:@"未找到 %@ 的内置官方参数素材，已安全中止（未做任何改动）。", info[@"title"] ?: @"该运营商"]);
            return NO;
        }
        if (![self ensureBaseGrants]) {
            if (error) *error = SA_MakeErrorCode(1001, @"系统目录读写权限未就绪，未改动任何文件。");
            return NO;
        }

        // 中国运营商使用 74.0.2 纯净底稿；Singtel 使用自身官方 74.0 carrier + V53 overrides 合并底稿。
        BOOL isSingtel = [cType isEqualToString:@"singtel"];
        NSString *cleanBaseName = isSingtel ? @"singtel_official_clean.plist" : [NSString stringWithFormat:@"%@_official_742_clean.plist", cType];
        NSString *cleanBasePath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:cleanBaseName];
        NSDictionary *cleanBase = [NSDictionary dictionaryWithContentsOfFile:cleanBasePath];
        if (![cleanBase isKindOfClass:[NSDictionary class]] || cleanBase.count < 20) {
            if (error) *error = SA_MakeError(@"内置官方纯净底稿读取失败，已安全中止（未改动手机文件）。");
            return NO;
        }

        [self reportProgress:0 total:5 title:@"① 收集本运营商 Overlay 并核对软链"];
        NSArray *myLinksAll = [self linkPathsForSlot:s];
        NSArray *myLinks = [myLinksAll subarrayWithRange:NSMakeRange(0, 4)];
        NSString *otherS = [s isEqualToString:@"2"] ? @"1" : @"2";
        NSMutableSet *otherRefs = [NSMutableSet set];
        for (NSString *lp in [self linkPathsForSlot:otherS]) {
            NSString *absT = SA_ResolvedLinkAbsPath(lp);
            if (absT.length) [otherRefs addObject:absT];
        }

        NSString *priDir = [kCBRoot stringByAppendingPathComponent:[self priBundleDirNameForCarrierType:cType]];
        NSString *sigDir = [priDir stringByAppendingPathComponent:@"signatures"];
        NSString *priRel = [self priRelPathForCarrierType:cType];

        for (NSString *lp in myLinks) {
            struct stat st;
            if (SA_Lstat(lp, &st) && !S_ISLNK(st.st_mode)) {
                if (error) *error = SA_MakeError([NSString stringWithFormat:@"位置 %@ 是实体文件或目录（非软链），出于安全已中止，未改动。", lp]);
                return NO;
            }
        }

        NSString *cpCurAbs = SA_ResolvedLinkAbsPath(myLinks[2]);
        NSString *opCurAbs = SA_ResolvedLinkAbsPath(myLinks[3]);
        [self log:@"本卡当前软链：\n  %@ -> %@\n  %@ -> %@\n  %@ -> %@\n  %@ -> %@",
            [(NSString *)myLinks[0] lastPathComponent], SA_ReadLink(myLinks[0]) ?: @"(无)",
            [(NSString *)myLinks[1] lastPathComponent], SA_ReadLink(myLinks[1]) ?: @"(无)",
            [(NSString *)myLinks[2] lastPathComponent], SA_ReadLink(myLinks[2]) ?: @"(无)",
            [(NSString *)myLinks[3] lastPathComponent], SA_ReadLink(myLinks[3]) ?: @"(无)"];

        NSMutableSet *mccSet = [NSMutableSet setWithArray:[self mccmncListForCarrierType:cType]];
        for (NSString *m in (info[@"mccmncList"] ?: @[])) [mccSet addObject:m];
        if (info[@"mccmnc"]) [mccSet addObject:info[@"mccmnc"]];
        NSArray *mccList = mccSet.allObjects;

        NSMutableSet *targetSet = [NSMutableSet set];
        struct stat stTmp;
        for (NSString *rp in @[cpCurAbs ?: @"", opCurAbs ?: @""]) {
            if (!rp.length || [otherRefs containsObject:rp]) continue;
            if ([rp hasPrefix:[kOverlayDir stringByAppendingString:@"/"]] && [rp hasSuffix:@".plist"]) {
                if (isSingtel && ![rp.lastPathComponent hasSuffix:@"+74.0.plist"]) continue;
                if (SA_Lstat(rp, &stTmp) && S_ISREG(stTmp.st_mode)) [targetSet addObject:rp];
            }
        }
        wq_grant(kOverlayDir);
        NSArray *ovFiles = [NSFileManager.defaultManager contentsOfDirectoryAtPath:kOverlayDir error:nil] ?: @[];
        for (NSString *f in ovFiles) {
            if (![f hasPrefix:@"device+carrier+"] || ![f hasSuffix:@".plist"]) continue;
            BOOL matchMCC = NO;
            for (NSString *mc in mccList) {
                if ([f hasPrefix:[NSString stringWithFormat:@"device+carrier+%@+", mc]]) { matchMCC = YES; break; }
            }
            if (!matchMCC) continue;
            if (isSingtel && ![f hasSuffix:@"+74.0.plist"]) continue;
            NSString *fp = [kOverlayDir stringByAppendingPathComponent:f];
            if ([otherRefs containsObject:fp]) continue;
            if (SA_Lstat(fp, &stTmp) && S_ISREG(stTmp.st_mode)) [targetSet addObject:fp];
        }
        // 额外确保当前 SIM 对应 MCCMNC 与主 MCCMNC 的运营商版本 Overlay 都在写入清单内，
        // 且在下方 ovBakSet 之前加入，保证新建文件被写前快照记录为 existed=NO、回滚时精确清理。
        NSString *hwCode = [self detectHardwareCode] ?: @"V64";
        NSMutableSet *mccToEnsure = [NSMutableSet set];
        if ([mccList containsObject:info[@"mccmnc"]]) [mccToEnsure addObject:info[@"mccmnc"]];
        NSString *simMc = info[@"simMCCMNC"] ?: @"";
        if ([mccList containsObject:simMc]) [mccToEnsure addObject:simMc];
        for (NSString *m in mccToEnsure) {
            for (NSString *ver in (isSingtel ? @[@"74.0"] : @[@"73.0", @"74.0.2"])) {
                NSString *fp = [kOverlayDir stringByAppendingPathComponent:[NSString stringWithFormat:@"device+carrier+%@+%@+%@.plist", m, hwCode, ver]];
                if ([otherRefs containsObject:fp]) continue;
                struct stat stF2;
                if (!SA_Lstat(fp, &stF2) || S_ISREG(stF2.st_mode)) [targetSet addObject:fp];
            }
        }
        if (isSingtel) {
            [self log:@"已收集本运营商 74.0 Overlay 目标 %lu 个：%@", (unsigned long)targetSet.count, [targetSet.allObjects componentsJoinedByString:@", "]];
        } else {
            [self log:@"已收集本运营商 Overlay 目标 %lu 个（73.0/74.0.2 同步统一）：%@",
                (unsigned long)targetSet.count, [targetSet.allObjects componentsJoinedByString:@", "]];
        }

        [self reportProgress:1 total:5 title:@"② 保存写入前完整快照（可随时回滚）"];
        NSString *root = [self backupsRootDir];
        NSString *baseDir = [root stringByAppendingPathComponent:@"original_baseline"];
        NSFileManager *fm = NSFileManager.defaultManager;

        NSMutableSet *allLinkSet = [NSMutableSet set];
        [allLinkSet addObjectsFromArray:[self linkPathsForSlot:@"1"]];
        [allLinkSet addObjectsFromArray:[self linkPathsForSlot:@"2"]];

        NSMutableSet *ovBakSet = [NSMutableSet setWithArray:targetSet.allObjects];
        for (NSString *p in @[cpCurAbs ?: @"", opCurAbs ?: @""]) {
            if (p.length && SA_Lstat(p, &stTmp) && S_ISREG(stTmp.st_mode)) [ovBakSet addObject:p];
        }
        for (NSString *p in [self existingOverlayPathsForMCCMNCList:mccList]) {
            if (isSingtel && ![p.lastPathComponent hasSuffix:@"+74.0.plist"]) continue;
            if (SA_Lstat(p, &stTmp) && S_ISREG(stTmp.st_mode)) [ovBakSet addObject:p];
        }
        NSArray *extraBak = [spec valueForKey:@"dst"];
        NSArray *dirsSnap = @[kCBRoot, kOverlayDir, kBundleLinksDir, kCBLibDir, kPrefsLinkDir, kQPEDir, priDir, sigDir];

        if (![fm fileExistsAtPath:[baseDir stringByAppendingPathComponent:@"manifest.json"]]) {
            if (![self recordSnapshotForDirs:dirsSnap links:allLinkSet.allObjects overlays:ovBakSet.allObjects extraFiles:extraBak backupDir:baseDir]) {
                if (error) *error = SA_MakeErrorCode(1002, @"原始基线备份保存失败，已安全中止（未写入任何文件）。");
                return NO;
            }
        }
        NSString *ts = [NSString stringWithFormat:@"%f", [NSDate date].timeIntervalSince1970];
        NSString *snapDir = [root stringByAppendingPathComponent:[@"install_" stringByAppendingString:ts]];
        int seq = 0;
        while ([fm fileExistsAtPath:snapDir]) {
            seq++;
            snapDir = [root stringByAppendingPathComponent:[NSString stringWithFormat:@"install_%@_%d", ts, seq]];
        }
        if (![self recordSnapshotForDirs:dirsSnap links:allLinkSet.allObjects overlays:ovBakSet.allObjects extraFiles:extraBak backupDir:snapDir]) {
            if (error) *error = SA_MakeErrorCode(1002, @"本次写入前快照保存失败，已安全中止（未写入任何文件）。");
            return NO;
        }
        [self log:@"✅ 写前快照已保存：%@", snapDir.lastPathComponent];

        NSMutableArray *createdFiles = [NSMutableArray array];
        NSMutableArray *createdDirs = [NSMutableArray array];
        for (NSString *lp in allLinkSet) {
            struct stat st; if (!SA_Lstat(lp, &st)) [createdFiles addObject:lp];
        }
        for (NSString *p in ovBakSet) {
            struct stat st; if (!SA_Lstat(p, &st) && ![createdFiles containsObject:p]) [createdFiles addObject:p];
        }
        for (NSDictionary *a in spec) {
            struct stat st; if (!SA_Lstat(a[@"dst"], &st) && ![createdFiles containsObject:a[@"dst"]]) [createdFiles addObject:a[@"dst"]];
        }

        NSString *posixErr = nil;
        BOOL ok = YES;
        NSString *failReason = nil;

        // 第 3 步：写入本运营商官方 PRI 与签名素材（仅作 DerPri 指向载体）
        if (ok) {
            [self reportProgress:2 total:5 title:[NSString stringWithFormat:@"③ 写入%@官方 PRI 与签名", info[@"title"]]];
            SA_PrepareDirWritable(kCBRoot, nil, &posixErr);
            if (!SA_PrepareDirWritable(priDir, createdDirs, &posixErr)) { ok = NO; failReason = posixErr ?: @"参数目录准备失败"; }
            if (ok && !SA_PrepareDirWritable(sigDir, createdDirs, &posixErr)) { ok = NO; failReason = posixErr ?: @"签名目录准备失败"; }

            if (ok) {
                for (NSDictionary *sp in spec) {
                    NSString *srcPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:sp[@"src"]];
                    NSData *srcData = [NSData dataWithContentsOfFile:srcPath];
                    if (!srcData.length || ![SA_SHA256Hex(srcData) isEqualToString:sp[@"sha"]]) {
                        ok = NO; failReason = [NSString stringWithFormat:@"App 内置官方素材 %@ 哈希校验失败", sp[@"src"]];
                        break;
                    }
                    NSString *dst = sp[@"dst"];
                    NSData *cur = [NSData dataWithContentsOfFile:dst];
                    if (cur.length && [SA_SHA256Hex(cur) isEqualToString:sp[@"sha"]]) {
                        [self log:@"  素材已在位且 SHA256 一致，跳过：%@", dst.lastPathComponent];
                        continue;
                    }
                    struct stat stF;
                    if (SA_Lstat(dst, &stF) && (stF.st_flags & UF_IMMUT)) chflags(dst.fileSystemRepresentation, stF.st_flags & ~UF_IMMUT);
                    if (!SA_WriteInPlace(dst, srcData, &posixErr)) {
                        ok = NO; failReason = [NSString stringWithFormat:@"写入素材 %@ 失败：%@", dst.lastPathComponent, posixErr ?: @""];
                        break;
                    }
                    chmod(dst.fileSystemRepresentation, 0644);
                    chown(dst.fileSystemRepresentation, 501, 501);
                    [self log:@"  ✅ 已写入官方素材：%@", dst.lastPathComponent];
                }
            }
            if (ok) {
                chmod(priDir.fileSystemRepresentation, 0755);
                chmod(sigDir.fileSystemRepresentation, 0755);
                chflags(priDir.fileSystemRepresentation, 0);
                chflags(sigDir.fileSystemRepresentation, 0);
            }
        }

        // 第 4 步：使用对应运营商的官方干净底稿，并把两项 PRI 标识设为该运营商官方值
        NSMutableArray *ovWriteList = [NSMutableArray arrayWithArray:[targetSet.allObjects sortedArrayUsingSelector:@selector(compare:)]] ?: [NSMutableArray array];
        if (cpCurAbs.length && [ovWriteList containsObject:cpCurAbs]) {
            [ovWriteList removeObject:cpCurAbs];
            [ovWriteList insertObject:cpCurAbs atIndex:0];
        }
        NSString *hw = [self detectHardwareCode] ?: @"V64";
        NSString *mcc = [info[@"mccmnc"] length] ? info[@"mccmnc"] : ([mccList.firstObject length] ? mccList.firstObject : @"46000");
        if (ok && ovWriteList.count == 0) {
            NSString *candVersion = isSingtel ? @"74.0" : @"73.0";
            NSString *candName = [NSString stringWithFormat:@"device+carrier+%@+%@+%@.plist", mcc, hw, candVersion];
            NSString *candPath = [kOverlayDir stringByAppendingPathComponent:candName];
            [ovWriteList addObject:candPath];
            [createdFiles addObject:candPath];
        }
        NSString *targetOverlay = ovWriteList.firstObject ?: cpCurAbs;

        if (ok) {
            [self reportProgress:3 total:5 title:@"④ 用官方纯净底稿统一 Overlay（仅加 DerPri 两键）"];
            NSMutableDictionary *finalDict = [cleanBase mutableCopy];
            [finalDict removeObjectForKey:@"DerPriFileVersion"];
            [finalDict removeObjectForKey:@"DerPriFileName"];

            // DerPriFileVersion 严格取官方 bundle overrides 原值，DerPriFileName 指向已写入官方 PRI 原字节的载体目录
            NSString *officialPriVer = kTargetPRIVersion;
            for (NSDictionary *sp in spec) {
                if ([sp[@"src"] hasSuffix:@"_bundle_root_override.plist"]) {
                    NSString *opPath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:sp[@"src"]];
                    NSDictionary *ovPl = [NSDictionary dictionaryWithContentsOfFile:opPath];
                    if ([ovPl[@"DerPriFileVersion"] isKindOfClass:[NSString class]]) officialPriVer = ovPl[@"DerPriFileVersion"];
                    break;
                }
            }
            finalDict[@"DerPriFileVersion"] = officialPriVer;
            finalDict[@"DerPriFileName"] = priRel;

            BOOL plmnManual = [info[@"plmnManual"] boolValue];
            if (plmnManual) {
                // 用户手动指定 PLMN：精确对齐 IMS 归属域 CarrierDomain 与 SupportedSIMs（移动/联通/电信通用）
                NSString *useMcc = info[@"mccmnc"] ?: @"";
                if (useMcc.length >= 5) {
                    NSString *mcc3 = [useMcc substringToIndex:3];
                    NSInteger mncInt = [[useMcc substringFromIndex:3] integerValue];
                    NSString *mnc3 = [NSString stringWithFormat:@"%03ld", (long)mncInt];
                    NSString *domain = [NSString stringWithFormat:@"ims.mnc%@.mcc%@.3gppnetwork.org", mnc3, mcc3];

                    if ([finalDict[@"SupportedSIMs"] isKindOfClass:[NSArray class]] && ![finalDict[@"SupportedSIMs"] containsObject:useMcc]) {
                        NSMutableArray *simsArr = [finalDict[@"SupportedSIMs"] mutableCopy];
                        [simsArr insertObject:useMcc atIndex:0];
                        finalDict[@"SupportedSIMs"] = simsArr;
                    }

                    NSMutableDictionary *imsD = [finalDict[@"IMSConfig"] isKindOfClass:[NSDictionary class]] ? [finalDict[@"IMSConfig"] mutableCopy] : [NSMutableDictionary dictionary];
                    NSMutableDictionary *imsSim = [imsD[@"SIM"] isKindOfClass:[NSDictionary class]] ? [imsD[@"SIM"] mutableCopy] : [NSMutableDictionary dictionary];
                    imsSim[@"impuFormat"] = @[@"imsi@carrierDomain"];
                    imsSim[@"impiFormat"] = @"imsi@carrierDomain";
                    imsSim[@"CarrierDomain"] = domain;
                    imsD[@"SIM"] = imsSim;
                    finalDict[@"IMSConfig"] = imsD;
                    [self log:@"  已按手动指定 PLMN（%@）精确写入 IMS 归属域：%@", useMcc, domain];
                }
            } else {
                // 自动模式：严格保留官方底稿原生 IMS 结构，不硬编码 CarrierDomain（防止读不到 SIM 码时兜底写死 mnc001 导致 46009 等号码无法打电话）
                if ([cType isEqualToString:@"unicom"] && [finalDict[@"IMSConfig"] isKindOfClass:[NSDictionary class]]) {
                    NSMutableDictionary *imsD = [finalDict[@"IMSConfig"] mutableCopy];
                    [imsD removeObjectForKey:@"SIM"];
                    finalDict[@"IMSConfig"] = imsD;
                    [self log:@"  联通自动模式：恢复官方原生 IMS 配置（不硬编码 CarrierDomain），由系统按 SIM 真实 IMSI 自动匹配归属域。"];
                } else {
                    [self log:@"  自动模式：保留官方底稿原生 IMS 归属域参数（未手动指定 PLMN）。"];
                }
            }

            if (![finalDict[@"DataIndicatorOverrideForNRMmwave"] isKindOfClass:[NSString class]]) {
                finalDict[@"DataIndicatorOverrideForNRMmwave"] = @"NRCA";
            }

            NSData *xml = [NSPropertyListSerialization dataWithPropertyList:finalDict format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
            if (!xml.length) { ok = NO; failReason = @"Overlay 字典序列化 XML 失败"; }

            if (ok) {
                SA_PrepareDirWritable(kOverlayDir, createdDirs, &posixErr);
                wq_grant(kOverlayDir);
                for (NSString *tp in ovWriteList) {
                    struct stat stF;
                    if (SA_Lstat(tp, &stF)) {
                        if (stF.st_flags & UF_IMMUT) chflags(tp.fileSystemRepresentation, stF.st_flags & ~UF_IMMUT);
                    }
                    wq_grant(tp);
                    if (!SA_WriteInPlace(tp, xml, &posixErr)) {
                        ok = NO; failReason = [NSString stringWithFormat:@"写入 %@ 失败：%@", tp.lastPathComponent, posixErr ?: @""];
                        break;
                    }
                    chmod(tp.fileSystemRepresentation, 0644);
                    chown(tp.fileSystemRepresentation, 501, 501);
                    NSDictionary *back = [NSDictionary dictionaryWithContentsOfFile:tp];
                    BOOL allMatch = (back.count == finalDict.count);
                    if (allMatch) {
                        for (NSString *k in finalDict) {
                            if (![back[k] isEqual:finalDict[k]]) { allMatch = NO; break; }
                        }
                    }
                    if (!allMatch) {
                        ok = NO; failReason = [NSString stringWithFormat:@"写入 %@ 后逐键读回校验不一致", tp.lastPathComponent];
                        break;
                    }
                    [self log:@"  ✅ 已统一为官方纯净参数并校验通过：%@（共 %lu 键，Show5GStandaloneSwitch=%@，NRCA=%@）",
                        tp.lastPathComponent, (unsigned long)back.count,
                        back[@"Show5GStandaloneSwitch"] ?: @"(无)", back[@"DataIndicatorOverrideForNRMmwave"] ?: @"(无)"];
                }
            }
        }

        // 第 5 步：软链归位与最小补齐（已有软链不重定向）
        if (ok) {
            [self reportProgress:4 total:5 title:@"⑤ 恢复原生软链架子与防回写锁"];
            SA_PrepareDirWritable(kBundleLinksDir, createdDirs, &posixErr);
            SA_PrepareDirWritable(kPrefsLinkDir, createdDirs, &posixErr);

            NSString *sysBundleDefault = @"/System/Library/Carrier Bundles/iPhone/CMCC_cn.bundle";
            if ([cType isEqualToString:@"unicom"]) sysBundleDefault = @"/System/Library/Carrier Bundles/iPhone/Unicom_cn.bundle";
            if ([cType isEqualToString:@"telecom"]) sysBundleDefault = @"/System/Library/Carrier Bundles/iPhone/ChinaTelecom_USIM_cn.bundle";
            if (isSingtel) sysBundleDefault = @"/System/Library/Carrier Bundles/iPhone/SingTel_sg.bundle";

            for (NSString *lp in @[myLinks[0], myLinks[1]]) {
                NSString *curAbs = SA_ResolvedLinkAbsPath(lp);
                NSString *curLnk = SA_ReadLink(lp) ?: @"";
                if ((curAbs.length && [curAbs isEqualToString:priDir]) || [curLnk rangeOfString:priDir.lastPathComponent].location != NSNotFound) {
                    if (!SA_SafeSymlink(lp, sysBundleDefault, &posixErr)) {
                        ok = NO; failReason = [NSString stringWithFormat:@"归位软链 %@ 失败：%@", lp.lastPathComponent, posixErr ?: @""];
                        break;
                    }
                    [self log:@"  ✅ 已将误改的软链恢复原系统指向：%@ -> %@", lp.lastPathComponent, sysBundleDefault];
                } else if (!curLnk.length) {
                    struct stat stL;
                    if (!SA_Lstat(lp, &stL)) {
                        if (SA_SafeSymlink(lp, sysBundleDefault, &posixErr)) {
                            if (![createdFiles containsObject:lp]) [createdFiles addObject:lp];
                            [self log:@"  补齐缺失 Bundle 软链：%@ -> %@", lp.lastPathComponent, sysBundleDefault];
                        }
                    }
                } else {
                    [self log:@"  保留现有 Bundle 软链指向不动：%@ -> %@", lp.lastPathComponent, curLnk];
                }
            }

            BOOL plmnManualLink = [info[@"plmnManual"] boolValue];
            if (ok && (plmnManualLink || isSingtel)) {
                NSString *plmn = info[@"mccmnc"] ?: @"";
                NSString *targetOv = nil;
                NSString *preferredVersion = isSingtel ? @"74.0" : @"74.0.2";
                NSString *preferredOverlay = [kOverlayDir stringByAppendingPathComponent:[NSString stringWithFormat:@"device+carrier+%@+%@+%@.plist", plmn, hw, preferredVersion]];
                if ([ovWriteList containsObject:preferredOverlay]) {
                    targetOv = preferredOverlay;
                } else {
                    for (NSString *p in ovWriteList) {
                        if ([p.lastPathComponent hasPrefix:[NSString stringWithFormat:@"device+carrier+%@+", plmn]]) { targetOv = p; break; }
                    }
                }
                if (!targetOv.length) targetOv = targetOverlay;
                if (targetOv.length) {
                    for (NSString *lp in @[myLinks[2], myLinks[3]]) {
                        SA_PrepareDirWritable([lp stringByDeletingLastPathComponent], createdDirs, &posixErr);
                        wq_grant([lp stringByDeletingLastPathComponent]);
                        if (!SA_SafeSymlink(lp, targetOv, &posixErr)) {
                            ok = NO; failReason = [NSString stringWithFormat:@"手动 PLMN 软链指向失败 %@：%@", lp.lastPathComponent, posixErr ?: @""];
                            break;
                        }
                        [self log:@"  ✅ 已按手动 PLMN（%@）设置 Overlay 软链：%@ -> %@", plmn, lp.lastPathComponent, targetOv.lastPathComponent];
                    }
                }
            } else if (ok) {
                for (NSString *lp in @[myLinks[2], myLinks[3]]) {
                    if (SA_ReadLink(lp).length > 0) {
                        [self log:@"  保留现有 Overlay 软链指向不动：%@ -> %@", lp.lastPathComponent, SA_ReadLink(lp)];
                        continue;
                    }
                    struct stat stL;
                    if (SA_Lstat(lp, &stL)) continue;
                    if (targetOverlay.length && SA_SafeSymlink(lp, targetOverlay, &posixErr)) {
                        if (![createdFiles containsObject:lp]) [createdFiles addObject:lp];
                        [self log:@"  补齐缺失 Overlay 软链：%@ -> %@", lp.lastPathComponent, targetOverlay.lastPathComponent];
                    }
                }
            }
        }

        for (NSString *d in @[kBundleLinksDir, kCBLibDir, kPrefsLinkDir, kOverlayDir, kQPEDir]) {
            SA_ApplyDirMode(d, 0555, YES, nil);
        }

        NSDictionary *sm = [NSJSONSerialization JSONObjectWithData:[NSData dataWithContentsOfFile:[snapDir stringByAppendingPathComponent:@"manifest.json"]] options:0 error:nil];
        NSDictionary *rootRec = sm[@"dirs"][kCBRoot];
        if ([rootRec[@"existed"] boolValue]) {
            unsigned int rmode = [rootRec[@"mode"] unsignedIntValue];
            unsigned int rflags = [rootRec[@"flags"] unsignedIntValue];
            wq_grant(kCBRoot);
            chflags(kCBRoot.fileSystemRepresentation, 0);
            chmod(kCBRoot.fileSystemRepresentation, (mode_t)rmode);
            chflags(kCBRoot.fileSystemRepresentation, rflags);
        }

        [self writeCreatedFiles:createdFiles dirs:createdDirs toSnapshotDir:snapDir mergeWithBaseline:YES];
        [snapDir writeToFile:[root stringByAppendingPathComponent:@"last_install_snapshot.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        self.runtimeCreatedFiles = [NSMutableArray arrayWithArray:createdFiles];
        self.runtimeCreatedDirs = [NSMutableArray arrayWithArray:createdDirs];

        if (!ok) {
            [self log:@"❌ 写入中途失败（%@），正在自动回滚到写入前快照…", failReason ?: @"未知"];
            NSError *rbErr = nil;
            BOOL rbOK = [self restoreFromSnapshotDirUnlocked:snapDir error:&rbErr];
            [self log:@"%@", rbOK ? @"✅ 已自动回滚到写入前状态，手机文件恢复原样。" : [NSString stringWithFormat:@"⚠️ 自动回滚提示：%@", rbErr.localizedDescription ?: @""]];
            if (error) *error = SA_MakeError([NSString stringWithFormat:@"%@（%@）", failReason ?: @"写入未完成", rbOK ? @"已自动恢复原状" : @"请点「恢复原配置」手动回滚"]);
            return NO;
        }

        [self reportProgress:5 total:5 title:@"✅ 写入完成，请手动关机再开机"];
        if (isSingtel) {
            [self log:@"🎉 %@（卡 %@）5G/5GA 配置写入完成！已使用 Singtel 74.0 / V53 PRI 6.2.161 素材，软链保持原生指向。请【手动关机再开机】生效。", info[@"title"], s];
        } else {
            [self log:@"🎉 %@（卡 %@）5G/5GA 配置写入完成！73.0 与 74.0.2 已统一为该运营商官方纯净参数，软链保持原生指向。请【手动关机再开机】生效。", info[@"title"], s];
        }
        return YES;
    } @finally {
        [opLockRef unlock];
    }
}

// 明文深度体检报告（提权读取真实软链、plist、Overlay 目录全量文件名与系统包详情，写入沙盒供 USB 直读）
- (NSDictionary *)deepDiagnosticSnapshotGrant:(BOOL)grant {
    BOOL granted = grant ? [self ensureBaseGrants] : NO;
    wq_grant(kCBRoot);
    wq_grant(kOverlayDir);
    wq_grant(kBundleLinksDir);
    wq_grant(kPrefsLinkDir);
    wq_grant(kSysBundlesRoot);
    wq_grant(@"/System/Library/Carrier Bundles");

    NSMutableString *r = [NSMutableString string];
    struct utsname un;
    uname(&un);
    NSDateFormatter *df = [[NSDateFormatter alloc] init];
    df.dateFormat = @"yyyy-MM-dd HH:mm:ss";
    [r appendFormat:@"══ 运营商5GA助手 1.3.3 明文深度体检报告 ══\n"];
    [r appendFormat:@"时间：%@\n设备硬件代号：%s\n系统目录提权：%@\n\n",
        [df stringFromDate:[NSDate date]], un.machine, granted ? @"已申请基础授权（成功）" : @"未提权/基础授权未通过"];

    // 1. 两张卡 SIM 与软链 + Overlay 详情
    for (NSString *s in @[@"1", @"2"]) {
        NSString *mcc = [self mccmncForSlot:s];
        NSString *cname = [self carrierNameForSlot:s];
        NSString *autoT = [self carrierTypeForSlotAuto:s];
        [r appendFormat:@"── 卡 %@ 信息：carrierName=%@，SIM MCCMNC=%@，自动识别=%@ ──\n", s, cname.length ? cname : @"(空)", mcc.length ? mcc : @"(空)", autoT];

        NSArray *links5 = [self linkPathsForSlot:s];
        for (int i = 0; i < links5.count; i++) {
            NSString *lp = links5[i];
            struct stat st;
            BOOL lx = SA_Lstat(lp, &st);
            NSString *kind = !lx ? @"不存在" : (S_ISLNK(st.st_mode) ? @"软链" : (S_ISREG(st.st_mode) ? @"普通文件" : @"目录/其他"));
            NSString *rl = SA_ReadLink(lp) ?: @"(无 readlink)";
            NSString *absT = SA_ResolvedLinkAbsPath(lp) ?: @"";
            [r appendFormat:@"  [%@] %@\n      类型：%@ | readlink: %@\n      解析绝对路径: %@\n", lp.lastPathComponent, @"", kind, rl, absT.length ? absT : @"-"];
            if (absT.length && [absT hasSuffix:@".plist"] && i < 4) {
                NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:absT];
                if (d) {
                    [r appendFormat:@"      Overlay 键数：%lu | DerPriFileVersion=%@ | DerPriFileName=%@\n",
                        (unsigned long)d.count, d[@"DerPriFileVersion"] ?: @"(无)", d[@"DerPriFileName"] ?: @"(无)"];
                    [r appendFormat:@"      DataIndicatorOverrideForNRMmwave=%@ | Enable5GStandaloneByDefault=%@ | Show5GStandaloneSwitch=%@ | SupportsVoNR=%@ | ShowVoNRSwitch=%@\n",
                        d[@"DataIndicatorOverrideForNRMmwave"] ?: @"(无)", d[@"Enable5GStandaloneByDefault"] ?: @"(无)",
                        d[@"Show5GStandaloneSwitch"] ?: @"(无)", d[@"SupportsVoNR"] ?: @"(无)", d[@"ShowVoNRSwitch"] ?: @"(无)"];
                    [r appendFormat:@"      SupportedSIMs=%@ | IMSConfig keys=%@\n",
                        d[@"SupportedSIMs"] ?: @"(无)", [d[@"IMSConfig"] isKindOfClass:[NSDictionary class]] ? [[d[@"IMSConfig"] allKeys] componentsJoinedByString:@","] : @"(非字典)"];
                } else {
                    struct stat pst;
                    BOOL pex = SA_Lstat(absT, &pst);
                    [r appendFormat:@"      （该 plist 暂无法读取为字典；lstat 存在=%d）\n", pex ? 1 : 0];
                }
            }
        }
        [r appendString:@"\n"];
    }

    // 2. 无后缀全局软链与 CarrierDefault.bundle
    [r appendString:@"── 全局/默认软链参考（本工具绝不修改）──\n"];
    for (NSString *p in @[
        [kPrefsLinkDir stringByAppendingPathComponent:@"com.apple.carrier.plist"],
        [kPrefsLinkDir stringByAppendingPathComponent:@"com.apple.operator.plist"],
        [kBundleLinksDir stringByAppendingPathComponent:@"CarrierBundle.bundle"],
        [kBundleLinksDir stringByAppendingPathComponent:@"OperatorBundle.bundle"],
        [kBundleLinksDir stringByAppendingPathComponent:@"CarrierDefault.bundle"]
    ]) {
        [r appendFormat:@"  %@ -> %@ （解析: %@）\n", p.lastPathComponent, SA_ReadLink(p) ?: @"(无/非软链)", SA_ResolvedLinkAbsPath(p) ?: @"-"];
    }

    // 3. 目录权限与锁状态 + Overlay 全量文件名列表
    [r appendString:@"\n── 关键目录权限与锁状态 ──\n"];
    NSArray *dlist = @[kCBRoot, kBundleLinksDir, kCBLibDir, kPrefsLinkDir, kOverlayDir, kQPEDir, kCarrierLabDir];
    for (NSString *d in dlist) {
        struct stat st;
        if (SA_Lstat(d, &st)) {
            [r appendFormat:@"  %@：mode=%04o，flags=%u（0555:%@，uchg:%@）\n", d.lastPathComponent, st.st_mode & 07777, st.st_flags,
                (st.st_mode & 07777) == 0555 ? @"是" : @"否", (st.st_flags & UF_IMMUT) ? @"有" : @"无"];
        } else {
            [r appendFormat:@"  %@：lstat 失败 errno=%d\n", d.lastPathComponent, errno];
        }
    }
    NSArray *ovAll = [NSFileManager.defaultManager contentsOfDirectoryAtPath:kOverlayDir error:nil];
    [r appendFormat:@"\n── Overlay 目录全部条目（共 %lu 项）──\n", (unsigned long)ovAll.count];
    for (NSString *f in [ovAll sortedArrayUsingSelector:@selector(compare:)]) {
        [r appendFormat:@"  %@\n", f];
    }

    // 4. BundleLinks 目录全量条目
    NSArray *blAll = [NSFileManager.defaultManager contentsOfDirectoryAtPath:kBundleLinksDir error:nil];
    [r appendFormat:@"\n── BundleLinks 目录全部条目（共 %lu 项）──\n", (unsigned long)blAll.count];
    for (NSString *f in [blAll sortedArrayUsingSelector:@selector(compare:)]) {
        NSString *p = [kBundleLinksDir stringByAppendingPathComponent:f];
        [r appendFormat:@"  %@ -> %@\n", f, SA_ReadLink(p) ?: @"(非软链)"];
    }

    // 5. 系统 Carrier Bundles/iPhone 中相关运营商包与 overrides 文件
    wq_grant(kSysBundlesRoot);
    NSArray *sysAll = [NSFileManager.defaultManager contentsOfDirectoryAtPath:kSysBundlesRoot error:nil];
    [r appendFormat:@"\n── 系统 %@ 中相关运营商包 ──\n（目录总条目数 %lu）\n", kSysBundlesRoot, (unsigned long)sysAll.count];
    for (NSString *b in [sysAll sortedArrayUsingSelector:@selector(compare:)]) {
        if (![b hasSuffix:@".bundle"]) continue;
        NSString *low = b.lowercaseString;
        if (!([low containsString:@"cmcc"] || [low containsString:@"cbn"] || [low containsString:@"unicom"] ||
              [low containsString:@"telecom"] || [low containsString:@"mobile"] || [low containsString:@"ctcc"] || [low containsString:@"china"] || [low containsString:@"singtel"])) continue;
        NSString *bp = [kSysBundlesRoot stringByAppendingPathComponent:b];
        NSArray *items = [NSFileManager.defaultManager contentsOfDirectoryAtPath:bp error:nil] ?: @[];
        NSMutableArray *ovs = [NSMutableArray array];
        for (NSString *it in items) if ([it containsString:@"override"] || [it isEqualToString:@"carrier.plist"] || [it isEqualToString:@"Info.plist"]) [ovs addObject:it];
        NSDictionary *ip = [NSDictionary dictionaryWithContentsOfFile:[bp stringByAppendingPathComponent:@"Info.plist"]];
        [r appendFormat:@"  [%@] 版本=%@ 相关文件=%@\n", b, ip[@"CFBundleVersion"] ?: @"?", [ovs componentsJoinedByString:@", "]];
    }

    // 6. 各运营商专属 PRI / 签名素材哈希核对
    [r appendString:@"\n── 各运营商专属 PRI 与签名文件状态核对 ──\n"];
    for (NSString *ct in @[@"cbn", @"cmcc", @"unicom", @"telecom", @"singtel"]) {
        NSArray *sp = [self bundledAssetsSpecForCarrierType:ct];
        [r appendFormat:@"【%@】目录 %@：\n", [self carrierTitleForType:ct], [self priBundleDirNameForCarrierType:ct]];
        for (NSDictionary *item in sp) {
            NSString *dst = item[@"dst"];
            NSData *b = [NSData dataWithContentsOfFile:dst];
            NSString *sha = SA_SHA256Hex(b);
            BOOL okH = b.length && [sha isEqualToString:item[@"sha"]];
            [r appendFormat:@"  %@/%@：%@（%lu B，SHA=%@%@）\n",
                dst.lastPathComponent.length ? [dst stringByDeletingLastPathComponent].lastPathComponent : @"",
                dst.lastPathComponent,
                b ? (okH ? @"✅ 哈希匹配" : @"⚠️ 哈希不符") : @"未找到/不可读",
                (unsigned long)b.length, [sha substringToIndex:MIN((NSUInteger)16, sha.length)], okH ? @"" : [NSString stringWithFormat:@"（期望前缀 %@）", [item[@"sha"] substringToIndex:16]]];
        }
    }

    NSString *full = r;
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (docs) {
        [full writeToFile:[docs stringByAppendingPathComponent:@"deep_diag_latest.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
    return @{@"ok": @YES, @"granted": @(granted), @"report_text": full};
}

#pragma mark - USB 数据线电脑指令轮询（Documents/task.json -> Documents/result.json）

- (void)startUsbPolling {
    if ([NSThread isMainThread]) {
        if (self.usbTimer) return;
        __weak typeof(self) ws = self;
        self.usbTimer = [NSTimer scheduledTimerWithTimeInterval:1.2 repeats:YES block:^(NSTimer * _) {
            [ws pollUsbTaskTick];
        }];
        [[NSRunLoop mainRunLoop] addTimer:self.usbTimer forMode:NSRunLoopCommonModes];
    } else {
        dispatch_async(dispatch_get_main_queue(), ^{ [self startUsbPolling]; });
    }
}

- (void)pollUsbTaskTick {
    if (self.usbTaskRunning) return;
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (!docs.length) return;
    NSString *taskPath = [docs stringByAppendingPathComponent:@"task.json"];
    NSData *td = [NSData dataWithContentsOfFile:taskPath];
    if (!td.length) return;
    NSDictionary *task = [NSJSONSerialization JSONObjectWithData:td options:0 error:nil];
    if (![task isKindOfClass:[NSDictionary class]]) return;
    NSString *tid = [task[@"id"] isKindOfClass:[NSString class]] ? task[@"id"] : nil;
    if (!tid.length || [tid isEqualToString:self.lastUsbTaskId]) return;

    NSString *op = [task[@"op"] isKindOfClass:[NSString class]] ? task[@"op"] : @"status";
    NSString *slot = [task[@"slot"] isKindOfClass:[NSString class]] ? task[@"slot"] : @"1";
    NSString *ct = [task[@"carrier_type"] isKindOfClass:[NSString class]] ? task[@"carrier_type"] : nil;

    // 消费即移除 task.json：避免 App 重启后重复执行旧的 install/restore 指令
    [[NSFileManager defaultManager] removeItemAtPath:taskPath error:nil];
    self.usbTaskRunning = YES;
    self.lastUsbTaskId = tid;
    [self log:@"📱 收到电脑 USB 指令：op=%@, id=%@", op, tid];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSMutableDictionary *res = [NSMutableDictionary dictionary];
        res[@"id"] = tid;
        res[@"op"] = op;
        NSDateFormatter *df = [[NSDateFormatter alloc] init];
        df.dateFormat = @"HH:mm:ss";
        res[@"finished_at"] = [df stringFromDate:[NSDate date]];
        @try {
            if ([op isEqualToString:@"diag"] || [op isEqualToString:@"deep_diag"]) {
                BOOL doGrant = task[@"grant"] ? [task[@"grant"] boolValue] : YES;
                NSDictionary *dr = [self deepDiagnosticSnapshotGrant:doGrant];
                res[@"ok"] = @YES;
                res[@"report_text"] = dr[@"report_text"] ?: @"";
            } else if ([op isEqualToString:@"status"]) {
                BOOL doGrant = task[@"grant"] ? [task[@"grant"] boolValue] : NO;
                NSDictionary *st = doGrant ? [self statusWithSystemGrantForSlot:slot carrierType:ct] : [self statusWithSlot:slot carrierType:ct];
                res[@"ok"] = st[@"ok"] ?: @NO;
                res[@"report_text"] = st[@"report_text"] ?: st[@"summary"] ?: @"";
            } else if ([op isEqualToString:@"install"]) {
                NSError *e = nil;
                BOOL ok = [self installForSlot:slot carrierType:ct error:&e];
                res[@"ok"] = @(ok);
                if (e) res[@"error"] = e.localizedDescription ?: @"未知错误";
                res[@"report_text"] = ok ? @"USB 远程写入成功，请手动关机再开机生效。" : (e.localizedDescription ?: @"USB 远程写入未完成");
            } else if ([op isEqualToString:@"restore"]) {
                NSError *e = nil;
                BOOL ok = [self restoreForSlot:slot carrierType:ct error:&e];
                res[@"ok"] = @(ok);
                if (e) res[@"error"] = e.localizedDescription ?: @"未知错误";
                res[@"report_text"] = ok ? @"USB 远程单卡隔离恢复成功（另一张卡未改动），请手动关机再开机。" : (e.localizedDescription ?: @"USB 远程恢复未完成");
            } else {
                res[@"ok"] = @NO;
                res[@"error"] = [NSString stringWithFormat:@"不支持的 op：%@", op];
            }
        } @catch (NSException *ex) {
            res[@"ok"] = @NO;
            res[@"error"] = [NSString stringWithFormat:@"执行异常：%@", ex.reason ?: @""];
        }

        NSData *outJ = [NSJSONSerialization dataWithJSONObject:res options:NSJSONWritingPrettyPrinted error:nil];
        if (outJ) [outJ writeToFile:[docs stringByAppendingPathComponent:@"result.json"] atomically:YES];
        self.usbTaskRunning = NO;
        dispatch_async(dispatch_get_main_queue(), ^{
            [[NSNotificationCenter defaultCenter] postNotificationName:kSAUsbDoneNotif object:res];
        });
    });
}

@end

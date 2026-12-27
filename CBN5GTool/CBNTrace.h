#import <Foundation/Foundation.h>

#ifdef __cplusplus
extern "C" {
#endif

// 在 main() 第一行调用：初始化启动日志与全局崩溃兜底（写入 App 的 Documents 目录）
void CBNTraceInit(void);
// 记录关键步骤：立即追加写入 Documents/boot_trace.log，并更新当前步骤指针供崩溃信号记录
void CBNTraceLog(NSString *fmt, ...) NS_FORMAT_FUNCTION(1, 2);
// 生成一份汇总诊断文件到 Documents/诊断日志汇总.txt，方便用户在「文件」App 中直接分享
NSString *CBNExportDiagnostics(void);

#ifdef __cplusplus
}
#endif

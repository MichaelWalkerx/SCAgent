export const severityColors: Record<string, string> = { CRITICAL: '#CF1322', HIGH: '#FA541C', MEDIUM: '#FAAD14', LOW: '#1677FF', UNKNOWN: '#8C8C8C' }
export const severityNames: Record<string, string> = { CRITICAL: '严重', HIGH: '高危', MEDIUM: '中危', LOW: '低危', UNKNOWN: '未知' }
export const statusNames: Record<string, string> = { PENDING: '等待扫描', QUEUED: '排队中', CLONING: '拉取源码', EXTRACTING: '安全解压', PARSING: '解析依赖', MATCHING: '漏洞匹配', AI_ANALYZING: 'AI 研判', COMPLETED: '已完成', FAILED: '失败', CANCELLED: '已取消' }
export const statusColors: Record<string, string> = { PENDING: 'default', QUEUED: 'processing', CLONING: 'processing', EXTRACTING: 'processing', PARSING: 'processing', MATCHING: 'processing', AI_ANALYZING: 'purple', COMPLETED: 'success', FAILED: 'error', CANCELLED: 'default' }
export const triageNames: Record<string, string> = { OPEN: '待处理', CONFIRMED: '已确认', FALSE_POSITIVE: '误报', ACCEPTED_RISK: '接受风险', FIXED: '已修复' }
export const verdictNames: Record<string, string> = { REACHABLE: '可达', LIKELY_REACHABLE: '可能可达', UNLIKELY: '低概率可达', NEEDS_MANUAL: '需人工复核' }
export const verdictColors: Record<string, string> = { REACHABLE: 'red', LIKELY_REACHABLE: 'orange', UNLIKELY: 'green', NEEDS_MANUAL: 'default' }
export const ecosystemNames: Record<string, string> = { java: 'Java', maven: 'Java / Maven', gradle: 'Java / Gradle', python: 'Python', pypi: 'Python', php: 'PHP', composer: 'PHP', go: 'Go', golang: 'Go', npm: 'Node.js', node: 'Node.js', rust: 'Rust', cargo: 'Rust / Cargo', nuget: '.NET / NuGet', dotnet: '.NET / NuGet', csharp: '.NET / NuGet', cpp: 'C / C++', conan: 'C/C++ / Conan', generic: 'C/C++ / vcpkg / CMake', vcpkg: 'C/C++ / vcpkg', cmake: 'C/C++ / CMake' }
export const resolutionSourceNames: Record<string, string> = { MVN_TREE: 'Maven 依赖树', LOCKFILE: '锁文件', STATIC_POM: '静态清单', STATIC_MANIFEST: '静态清单', CMAKE_STATIC: 'CMake 静态解析', DEPS_DEV: 'deps.dev 展开', AI_INFERRED: 'AI 推断' }
export const resolutionSourceColors: Record<string, string> = { MVN_TREE: 'green', LOCKFILE: 'green', STATIC_POM: 'default', STATIC_MANIFEST: 'default', CMAKE_STATIC: 'default', DEPS_DEV: 'blue', AI_INFERRED: 'orange' }
export const runningStatuses = ['PENDING', 'QUEUED', 'CLONING', 'EXTRACTING', 'PARSING', 'MATCHING', 'AI_ANALYZING']
export const dataScopeNames: Record<string, string> = { ALL: '全部数据', DEPT_AND_CHILD: '本部门及子部门', DEPT_ONLY: '仅本部门', SELF_ONLY: '仅本人数据' }
export const formatTime = (value?: string) => value ? new Intl.DateTimeFormat('zh-CN', { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }).format(new Date(value)) : '—'
export const duration = (start?: string, end?: string) => {
  if (!start) return '—'
  const seconds = Math.max(0, Math.floor(((end ? new Date(end) : new Date()).getTime() - new Date(start).getTime()) / 1000))
  return seconds < 60 ? `${seconds} 秒` : `${Math.floor(seconds / 60)} 分 ${seconds % 60} 秒`
}

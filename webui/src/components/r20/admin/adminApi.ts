/** Administrator console API helpers and display labels. Codes stay visible next to labels. */

export type Role = 'admin' | 'analyst' | 'viewer';
export type AdminUser = {
  id: string; username: string; role: Role; disabled_at: string | null; created_at?: string;
  active_sessions?: number; last_login_at?: string | null; dataset_grants?: number;
};
export type DatasetRef = { id: string; name: string; batch?: string };

export class AdminError extends Error {
  constructor(public status: number, public code: string, message: string) { super(message); }
}

export async function adminRequest<T = any>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch('/api/v3' + path, {
    ...init, credentials: 'same-origin', cache: 'no-store',
    headers: { ...(typeof init.body === 'string' ? { 'Content-Type': 'application/json' } : {}), ...init.headers },
  });
  const raw = await response.text();
  let value: any = {};
  try { value = raw ? JSON.parse(raw) : {}; } catch { value = { error: { message: raw || response.statusText } }; }
  if (!response.ok) {
    if (response.status === 401) window.dispatchEvent(new Event('cpag-session-expired'));
    const code = value?.error?.code ?? 'request_failed';
    throw new AdminError(response.status, code, adminRemedy(code) ?? value?.error?.message ?? response.statusText);
  }
  window.dispatchEvent(new Event('wb-synced'));
  return value as T;
}

export const send = (method: string, document?: unknown): RequestInit => ({ method, ...(document === undefined ? {} : { body: JSON.stringify(document) }) });

const remedies: Record<string, string> = {
  last_admin: '至少要保留一个启用中的管理员。请先启用或提升另一个管理员。',
  self_disable: '不能停用当前登录的账号。请让另一位管理员操作。',
  owner_grant: '数据集创建者的所有者权限是来源记录，不能移除。',
  invalid_user: '用户名需 2–100 个字符，密码需 12–72 字节。',
  invalid_user_update: '修改无效。密码需 12–72 字节，角色只能是管理员、分析员或只读者。',
  user_conflict: '用户名已存在。',
  audit_query_timeout: '审计查询超时。请缩小筛选范围后重试。',
  operations_schema_not_ready: '数据库尚未应用 Worker 观测迁移（017），运行状况不可用。',
  forbidden: '当前账号没有管理员权限。',
};
export function adminRemedy(code: string) { return remedies[code]; }
export function errorText(error: unknown) {
  if (error instanceof AdminError) return `${error.message}（${error.status} ${error.code}）`;
  return error instanceof Error ? error.message : String(error);
}

export const roleLabels: Record<Role, string> = { admin: '管理员', analyst: '分析员', viewer: '只读者' };
export const accessLabels: Record<string, string> = { owner: '所有者', analyst: '分析', viewer: '只读' };

export const alertLabels: Record<string, string> = {
  queue_wait_exceeded: '排队等待超过阈值',
  workers_unavailable: '有可执行任务，但没有在线 Worker',
  worker_heartbeat_stale: '执行中任务的 Worker 心跳过期',
  lease_expired: '执行租约已过期，等待回收',
  retry_pending: '有任务等待重试',
  parse_failures_recorded: '保留的任务错误中有解析失败',
  resource_failures_recorded: '保留的任务错误中有资源失败',
  storage_failures_recorded: '保留的任务错误中有存储失败',
  disk_space_low: '可用磁盘空间低于阈值',
  storage_access_unavailable: '存储目录不可访问',
  storage_directory_unavailable: '存储目录不存在',
  storage_read_only: '存储为只读',
  storage_space_low: '存储空间不足',
  storage_space_unavailable: '无法读取存储空间',
  preparation_cleanup_unavailable: '评估准备清理不可用',
};
export const storageLabels: Record<string, string> = {
  shared_inputs: '共享输入', catalog_inputs: '目录原件', shared_jobs: '运行产物', control: '控制目录',
};
export const errorCategoryLabels: Record<string, string> = {
  all: '全部', parse: '解析', storage: '存储', resource: '资源', execution: '执行',
};
export const workerKindLabels: Record<string, string> = { claim: '领取', heartbeat: '心跳' };

/** Known audit actions, grouped for the filter. Unknown codes still render as their code. */
export const auditActionGroups: [string, [string, string][]][] = [
  ['账号', [['login', '登录'], ['logout', '退出登录'], ['user_create', '创建用户'], ['user_role_change', '修改角色'], ['user_disable', '停用用户'], ['user_enable', '启用用户'], ['user_password_reset', '重置密码'], ['user_sessions_revoke', '注销会话']]],
  ['授权', [['acl_grant', '授予数据集权限'], ['acl_revoke', '移除数据集权限'], ['request_rejected', '请求被拒绝']]],
  ['数据', [['dataset_create', '创建数据集'], ['file_upload', '上传原件'], ['file_download', '下载原件'], ['config_create', '保存配置版本'], ['preflight', '接收预检']]],
  ['运行', [['run_create', '提交运行'], ['run_gate_rejected', '提交门禁拒绝'], ['run_retry', '重试运行'], ['run_cancel_request', '请求取消'], ['run_cancel', '取消运行'], ['result_read', '读取结果'], ['compact_query', '紧凑结果查询'], ['artifact_list', '列出产物'], ['artifact_download', '下载产物'], ['legacy_artifact_list', '列出旧版产物'], ['legacy_artifact_download', '下载旧版产物']]],
  ['评估', [['evaluation_import', '导入评估'], ['evaluation_list_read', '读取评估列表'], ['evaluation_input_read', '读取评估输入'], ['evaluation_preparation_request', '请求评估准备'], ['evaluation_preparation_read', '读取评估准备']]],
];
const actionLabelMap = new Map(auditActionGroups.flatMap(([, items]) => items));
export function actionLabel(code: string) { return actionLabelMap.get(code) ?? code; }

/** ok/accepted/queued are normal outcomes; anything else is a refusal or failure worth reading. */
export function outcomeTone(outcome: string) {
  if (outcome === 'ok') return 'ok';
  if (outcome === 'accepted' || outcome === 'queued') return 'muted';
  return 'danger';
}

export function dateTime(value?: string | null) { return value ? new Date(value).toLocaleString('zh-CN', { hour12: false }) : '—'; }
export function ago(seconds?: number | null) {
  if (seconds == null || !Number.isFinite(seconds)) return '—';
  if (seconds < 60) return `${Math.round(seconds)} 秒前`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} 分钟前`;
  if (seconds < 86400) return `${(seconds / 3600).toFixed(1)} 小时前`;
  return `${Math.round(seconds / 86400)} 天前`;
}
export function duration(seconds?: number | null) {
  if (seconds == null || !Number.isFinite(seconds) || seconds <= 0) return '0 秒';
  if (seconds < 60) return `${Math.round(seconds)} 秒`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} 分钟`;
  return `${(seconds / 3600).toFixed(1)} 小时`;
}
export function bytes(value?: number) {
  if (value == null || !Number.isFinite(value)) return '—';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let n = value, i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${units[i]}`;
}
export function shortId(id?: string | null) { return !id ? '—' : id.length > 12 ? id.slice(0, 8) + '…' : id; }
export function passwordBytes(value: string) { return new TextEncoder().encode(value).length; }

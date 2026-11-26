/** Display labels for intake preflight codes. Unknown codes are shown verbatim so nothing is hidden. */
export const gapLabels: Record<string, string> = {
  authorization: '授权材料（用途、依据、复核人）',
  time_basis: '时间基准（时区、精度、同步依据）',
  mapping: '映射材料（单位、设备映射、有效期）',
  second_source: '缺少第二来源',
  source: '来源说明',
  release: '发布批次',
};
export const errorLabels: Record<string, string> = {
  missing_file: '原件缺失',
  checksum_mismatch: '哈希或大小不一致',
  unsafe_path: '路径不安全',
  batch_conflict: '批次身份冲突',
  unsupported_format: '格式不受支持',
  manifest_invalid: '清单无效',
  file_changed: '读取期间原件发生变化',
};
export const statusLabels: Record<string, { label: string; tone: 'ok' | 'warn' | 'bad' | 'muted' }> = {
  ready_for_manual_review: { label: '可进入人工复核', tone: 'ok' },
  material_gaps: { label: '存在材料缺口', tone: 'warn' },
  single_source_review: { label: '仅单一来源', tone: 'warn' },
  invalid: { label: '原件包无效', tone: 'bad' },
};
export const scopeLabels: Record<string, string> = { dual_source: '双源（网络 + 工艺）', network_only: '仅网络', process_only: '仅工艺', unknown: '未知' };
export const nextStepLabels: Record<string, string> = {
  fix_package: '修正原件包后重新预检',
  review_single_source_only: '仅可单源复核；补充第二来源',
  supply_materials: '补齐材料后重新预检',
  manual_intake_review: '进行人工接收复核',
};
export function label(map: Record<string, string>, code: unknown) {
  const key = String(code ?? '');
  return map[key] ?? (key || '未说明');
}
export function bytes(value: number) {
  if (!Number.isFinite(value)) return '—';
  if (value >= 1024 * 1024) return (value / 1024 / 1024).toFixed(1) + ' MiB';
  if (value >= 1024) return (value / 1024).toFixed(1) + ' KiB';
  return value + ' B';
}

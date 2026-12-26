/**
 * 营养均衡累计分析核心算法（任务书 B2，2026-12-13）
 * 纯函数，无副作用，getIntake 以参数注入，便于单元测试。
 * 数据来源：pub_nutrient_dri（CN_2023 / US_2005）
 */

export interface DriRow {
  nutrient_code: string;
  gender: string | null;
  age_min: number;
  age_max: number;
  age_unit: 'month' | 'year';
  life_stage: string;
  metric: string;
  value: string;
  value_min: number | null;
  value_max: number | null;
  unit: string;
  source_table: string;
}

export interface DailyTarget {
  value: number | null;
  unit: string;
  source: string;
  available: boolean;
}

export function monthsBetween(birth: Date, on: Date): number {
  return (on.getFullYear() - birth.getFullYear()) * 12
       + (on.getMonth() - birth.getMonth());
}

export function getDailyTarget(
  driRows: DriRow[],
  nutrient: string,
  birthDate: string,
  gender: 'male' | 'female',
  lifeStage: string,
  onDate: Date,
): DailyTarget {
  const birth = new Date(birthDate);
  const ageMonths = monthsBetween(birth, onDate);
  const ageYears = Math.floor(ageMonths / 12);
  const ageUnit: 'month' | 'year' = ageYears < 1 ? 'month' : 'year';
  const age = ageUnit === 'month' ? ageMonths : ageYears;

  const match = (r: DriRow) =>
    r.nutrient_code === nutrient &&
    (r.gender === gender || r.gender === null) &&
    r.age_unit === ageUnit &&
    r.age_min <= age && age <= r.age_max &&
    r.life_stage === lifeStage;

  const row = driRows.find(r => match(r) && r.metric === 'RNI')
           ?? driRows.find(r => match(r) && r.metric === 'AI');

  if (!row) return { value: null, unit: '', source: '', available: false };

  // 红线2：禁止拆解复合值（50~65 / 1700/3000 / ≤2000）。
  // 这类值代表区间或双口径（如水的饮水值/总水值），parseFloat 会静默取
  // 下限或第一值（50~65→50、1700/3000→1700），产生错误建议。
  // 检测到复合写法时不返回单一数字，让前端如实显示「暂无该年龄段数据」。
  if (/[~/≤≥<>]/.test(row.value)) {
    return { value: null, unit: row.unit, source: row.source_table, available: false };
  }

  const num = parseFloat(row.value);
  return {
    value: Number.isFinite(num) ? num : null,
    unit: row.unit,
    source: row.source_table,
    available: Number.isFinite(num),
  };
}

export interface BalanceResult {
  nutrient: string;
  days: number;
  daysWithData: number;
  daysNoData: number;
  totalIntake: number;
  totalTarget: number;
  diff: number;
  ratio: number;
  daysMet: number;
  avgIntake: number;
  avgTarget: number;
  unit: string;
  source: string;
  /** 有可用 DRI 目标（非无数据、非复合值）——与 getDailyTarget.available 同义。 */
  available: boolean;
  /**
   * hasIntake 判定边界：本期该营养素「出现在摄入汇总里」——任一天 getIntake
   * 返回的映射含该 key 即为 true，即使值为 0（{protein: 0}=吃了但该营养素计 0）。
   * key 缺失（食物本身无该营养素数据）才算无摄入；这两种在数据上无法再细分。
   * 因此 hasIntake 不表示「摄入量 > 0」，也不表示达标；与 available 正交。
   */
  hasIntake: boolean;
}

export function dateRange(start: string, end: string): string[] {
  const out: string[] = [];
  const s = new Date(start), e = new Date(end);
  for (let d = new Date(s); d <= e; d.setUTCDate(d.getUTCDate() + 1)) {
    out.push(d.toISOString().slice(0, 10));
  }
  return out;
}

export async function cumulativeBalance(
  driRows: DriRow[],
  opts: {
    birthDate: string;
    gender: 'male' | 'female';
    lifeStage: string;
    nutrients: string[];
    startDate: string;
    endDate: string;
    metThreshold?: number;
    getIntake: (date: string) => Promise<Record<string, number>>;
  },
): Promise<BalanceResult[]> {
  const threshold = opts.metThreshold ?? 0.8;
  const dates = dateRange(opts.startDate, opts.endDate);
  const results: BalanceResult[] = [];

  for (const nutrient of opts.nutrients) {
    let totalIntake = 0, totalTarget = 0;
    let daysMet = 0, daysNoData = 0, daysWithData = 0;
    let unit = '', source = '';
    // hasIntake：该 key 是否在任一天的汇总里出现过（与摄入量大小无关）。
    let hasIntakeKey = false;

    for (const date of dates) {
      const intakeMap = await opts.getIntake(date);
      // 边界：key 出现即「有摄入记录」，值为 0 也算；key 缺失才算无摄入。
      if (Object.prototype.hasOwnProperty.call(intakeMap, nutrient)) hasIntakeKey = true;
      const intake = intakeMap[nutrient] ?? 0;
      const target = getDailyTarget(
        driRows, nutrient, opts.birthDate, opts.gender, opts.lifeStage, new Date(date)
      );

      totalIntake += intake;

      if (!target.available) { daysNoData++; continue; }

      daysWithData++;
      totalTarget += target.value!;
      unit = target.unit;
      source = target.source;
      if (intake >= target.value! * threshold) daysMet++;
    }

    results.push({
      nutrient,
      days: dates.length,
      daysWithData,
      daysNoData,
      totalIntake,
      totalTarget,
      diff: totalIntake - totalTarget,
      ratio: totalTarget > 0 ? totalIntake / totalTarget : 0,
      daysMet,
      avgIntake: daysWithData > 0 ? totalIntake / daysWithData : 0,
      avgTarget: daysWithData > 0 ? totalTarget / daysWithData : 0,
      unit,
      source,
      available: daysWithData > 0,
      // key 出现即算有摄入记录（{protein:0} 算、key 缺失不算），见 BalanceResult 注释。
      hasIntake: hasIntakeKey,
    });
  }

  return results;
}

/* ==========================================================================
 * B3 周/月营养均衡报告（任务书 B3，2026-12-13）
 * 复用上方 B2 的 getDailyTarget / cumulativeBalance，不重复实现取数与判定。
 * ========================================================================== */

export interface BalanceReport {
  period: 'week' | 'month';
  startDate: string;
  endDate: string;
  days: number;
  nutrients: BalanceResult[];
  summary: {
    overallRatio: number;
    /** 排序池（有目标且有摄入）为空时为 null，不塞空字符串。 */
    bestNutrient: string | null;
    worstNutrient: string | null;
    /** 没有可用 DRI 目标（无该年龄段数据 / 复合值）——可用但没吃的不算进来。 */
    noTargetNutrients: string[];
    /** 有可用 DRI 目标但本期完全没摄入——与 noTargetNutrients 互斥；不含食物库无成分数据的 code。 */
    noIntakeNutrients: string[];
    /** 有 DRI 目标但食物库（food_nutrients）无成分数据——key 永不出现，非「没吃」。 */
    noFoodDataNutrients: string[];
    daysWithoutLog: number;
  };
}

/**
 * GET /api/balance/report 的实际响应形状。
 * targetStatus 由路由层计算后挂在顶层（c.json({ ...report, targetStatus })），
 * 不属于 generateReport 的 BalanceReport 返回值，故单独定义，避免前端按
 * BalanceReport 标注响应时读不到该字段。
 * - ok：至少一个营养素有可用 DRI 目标；
 * - none_for_profile：全无目标（如 CN_2023 下的孕期/哺乳期），前端据此提示。
 */
export type BalanceReportResponse = BalanceReport & {
  targetStatus: 'ok' | 'none_for_profile';
};

/** 19 个核心营养素，逐字沿用任务书 B3，不做增删。 */
export const CORE_NUTRIENTS: string[] = [
  'energy', 'protein', 'fat', 'carb', 'fiber',
  'calcium', 'iron', 'zinc', 'selenium', 'iodine',
  'vitamin_a', 'vitamin_c', 'vitamin_d', 'vitamin_e',
  'vitamin_b1', 'vitamin_b2', 'vitamin_b6', 'vitamin_b12', 'folate',
];

/**
 * 食物成分库（food_nutrients）零覆盖的营养素 code。
 * 实测依据（2026-12-14）：nutrients 表 39 个 code，food_nutrients 仅覆盖 35 个
 * （35 × 1044 食物 = 36540 行满格）；零覆盖的 4 个为 alcohol/biotin/fat_trans/iodine。
 * 后果：无论用户吃什么，这些 code 的 key 都不会出现在 getIntake 汇总里，
 * 若误判为「没摄入」会对用户说假话。故单列 noFoodDataNutrients，不进 noIntakeNutrients。
 * 注：CORE_NUTRIENTS 19 项中只有 iodine 落在此集合；alcohol/fat_trans 无 DRI 目标、
 * biotin 有 DRI 但不在 CORE_NUTRIENTS，均不会出现在报告里。
 * 若将来食物库补齐这些成分数据，需同步更新本常量。
 */
export const NO_FOOD_DATA_CODES: string[] = ['alcohol', 'biotin', 'fat_trans', 'iodine'];

/**
 * 兼容两种用户对象形状：D1 行是 snake_case（B1 新增字段），
 * 上层 TS 调用方常用 camelCase。两者都接受，避免取到 undefined。
 */
export interface ReportUser {
  birth_date?: string;
  birthDate?: string;
  gender: 'male' | 'female';
  life_stage?: string;
  lifeStage?: string;
}

/**
 * UTC 日历日，口径与 /api/logs、/api/logs/summary 的
 * `new Date().toISOString().slice(0, 10)` 完全一致。
 * 不用本地 getFullYear/getMonth/getDate，否则北京时间 0–8 点
 * 写入的日志（UTC 仍是前一日）会与周报边界错位一天。
 */
function ymd(d: Date): string {
  return d.toISOString().slice(0, 10);
}

/**
 * 日历周 / 日历月（任务书原文：week=本周一~周日, month=月初~月末），全程 UTC。
 * 缺陷A：不是滚动 7/30 天窗口。缺陷B：end 夹到今天，未来日期不算「没记录」。
 * 返回区间已按今天截断，因此 days 不再是常量 7/30，而是实际经过天数。
 */
export function periodRange(
  period: 'week' | 'month',
  onDate: Date = new Date(),
): { start: string; end: string } {
  const today = new Date(onDate);
  const todayStr = ymd(today);

  let start: Date;
  let nominalEnd: Date;
  if (period === 'week') {
    // getUTCDay: 0=周日..6=周六；回退到本周一 = -(day+6)%7 天
    const backToMonday = (today.getUTCDay() + 6) % 7;
    start = new Date(today);
    start.setUTCDate(start.getUTCDate() - backToMonday);
    nominalEnd = new Date(start);
    nominalEnd.setUTCDate(nominalEnd.getUTCDate() + 6); // 周日
  } else {
    start = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), 1));
    // 月末 = 下月 0 号，自动处理 28/29/30/31 天
    nominalEnd = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth() + 1, 0));
  }

  // 夹到今天：未来日期尚未发生，不计入、不算缺记录。
  const startStr = ymd(start);
  const nominalEndStr = ymd(nominalEnd);
  const end = nominalEndStr > todayStr ? todayStr : nominalEndStr;
  return { start: startStr, end };
}

export async function generateReport(
  driRows: DriRow[],
  user: ReportUser,
  period: 'week' | 'month',
  getIntake: (date: string) => Promise<Record<string, number>>,
  /** 可选基准日，便于测试注入固定日期；生产调用省略即用当天。 */
  onDate: Date = new Date(),
): Promise<BalanceReport> {
  const { start, end } = periodRange(period, onDate);
  const dates = dateRange(start, end);

  // 缺陷E：缺生日必须显式失败，不静默兜底空串（空串→new Date('')→Invalid Date→年龄 NaN→错档匹配）。
  const birthDate = user.birthDate ?? user.birth_date;
  if (!birthDate || Number.isNaN(new Date(birthDate).getTime())) {
    throw new Error('generateReport: 缺少有效生日（birthDate / birth_date）');
  }
  const lifeStage = user.lifeStage ?? user.life_stage ?? 'normal';

  // 预取全量：先把整段日期的摄入一次性取齐，再交给 cumulativeBalance 复用。
  // 查询次数仍为天数（周报 7 次，不是 19×7），但 cache 一定完整——不再依赖
  // cumulativeBalance 是否进入「营养素×日期」循环（全 available=false 时那循环可能不取数）。
  const intakeCache = new Map<string, Record<string, number>>();
  // B7 性能口径（2026-12-14）：原 for 循环内 await 为串行 D1 往返（周报 7 次、月报最多 31 次）。
  // 改并发预取：查询次数不变、cache 完整性不变（daysWithoutLog 仍精确），仅由串行改为并发。
  // 并发上限由线上月报实测确认，不凭猜测预加分批复杂度。
  const prefetched = await Promise.all(dates.map(d => getIntake(d)));
  dates.forEach((d, i) => intakeCache.set(d, prefetched[i]));
  const cachedGetIntake = async (date: string): Promise<Record<string, number>> =>
    intakeCache.get(date) ?? {};

  const nutrients = await cumulativeBalance(driRows, {
    birthDate,
    gender: user.gender,
    lifeStage,
    nutrients: CORE_NUTRIENTS,
    startDate: start,
    endDate: end,
    getIntake: cachedGetIntake,
  });

  // available = 有目标；hasIntake = 有摄入。排序池取交集：
  // 「有目标但没吃」不参与排名（否则全空周 ratio 全 0 却 best/worst 非空）。
  const pool = nutrients.filter(n => n.available && n.hasIntake);
  const sorted = [...pool].sort((a, b) => b.ratio - a.ratio);
  const overallRatio = pool.length > 0
    ? pool.reduce((sum, n) => sum + n.ratio, 0) / pool.length
    : 0;

  const noTargetNutrients = nutrients.filter(n => !n.available).map(n => n.nutrient);
  // 食物库零覆盖的 code（如 iodine）key 永不出现，不能算「没吃」，单独归类。
  const noFoodDataNutrients = nutrients
    .filter(n => n.available && NO_FOOD_DATA_CODES.includes(n.nutrient))
    .map(n => n.nutrient);
  const noIntakeNutrients = nutrients
    .filter(n => n.available && !n.hasIntake && !NO_FOOD_DATA_CODES.includes(n.nutrient))
    .map(n => n.nutrient);

  // 缺陷D：直接从已建好的 intakeCache 推，不依赖 cumulativeBalance 内部记账。
  // 空 Map / 未写入的 key 用 ?? {} 兜底 → 空对象即「无记录」，不会漏判成 0。
  const daysWithoutLog = dates.filter(
    d => Object.keys(intakeCache.get(d) ?? {}).length === 0,
  ).length;

  return {
    period,
    startDate: start,
    endDate: end,
    // 日历区间经「夹到今天」后的实际天数：周报 1..7，月报 1..31，不是常量。
    days: dates.length,
    nutrients,
    summary: {
      overallRatio,
      bestNutrient: sorted.length > 0 ? sorted[0].nutrient : null,
      worstNutrient: sorted.length > 0 ? sorted[sorted.length - 1].nutrient : null,
      noTargetNutrients,
      noIntakeNutrients,
      noFoodDataNutrients,
      daysWithoutLog,
    },
  };
}

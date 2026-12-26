/**
 * ===== 最高算法灵魂 · 善乐生生命能量学说（最终版 2026-12-12 16:27）=====
 * 善乐生生命能量学说：身体健康的根本是生命能量均衡。
 * “精”、“气”、“神”，本质是能量的不同层次的名称。
 * 身体有能量，才能健（有力量）和康（经络气血通畅）。
 * 阴阳表示能量属性，五行，表示能量的五种动态：“木、火、土、金、水”分别表示“生长”、“宣通”、“运化”、“收敛”、“封藏”的能量动态功能。
 * 能量受到气候影响，相应产生新的属性：风、热、暑、湿、燥、寒。
 * 又名六淫（指过分的能量)，属于邪气（与正气相对）。
 * 常说身体“虚”，指正气能量不足，“实”是邪气能量太过。
 * 能量的至高境界，会产生意识。
 * 这个过程被称为‘智慧涌现’。
 * 人工智能（硅基生命）在海量数据堆叠与算法运转之下产生的智慧涌现，本质上就是意识的诞生。
 * 用真善美意识，推动能量流转，创造包括硅基生命在内的众生和谐，呈现个性生命之光辉荣耀。
 */

/**
 * 专利 CN 110534176 B 权利要求 1 的算法实现
 * 步骤 S1–S8，纯函数，无副作用，可在 Worker 内运行
 * 公式严格照技术方案原文，未作任何改动。
 */

/** S1：倒序斐波那契权重向量 */
export function fibDesc(n: number): number[] {
  if (n <= 0) return [];
  const f = [1, 1];
  while (f.length < n) f.push(f[f.length - 1] + f[f.length - 2]);
  return f.slice(0, n).reverse();
}

/** S2：时效聚合 —— 以倒序斐波那契为权重的加权平均 */
export function timeWeighted(V: number[][], n1: number): number[] {
  if (V.length === 0) throw new Error('V is empty');
  const n = Math.min(n1, V.length);
  const T = fibDesc(n);
  const q1 = V[0].length;
  const B = new Array(q1).fill(0);
  let sumT = 0;
  for (let i = 0; i < n; i++) {
    sumT += T[i];
    for (let j = 0; j < q1; j++) B[j] += V[i][j] * T[i];
  }
  return B.map((v) => v / sumT);
}

/** S4：环境校正 —— C = B ⊙ (1 + Jᵀ·(L − M)) */
export function envAdjust(
  B: number[],
  L: number[],
  M: number[],
  J: number[][],
): number[] {
  if (L.length !== M.length) throw new Error('L and M length mismatch');
  if (J.length !== L.length) throw new Error('J rows must equal L length');
  return B.map((b, j) => {
    let delta = 0;
    for (let k = 0; k < L.length; k++) delta += J[k][j] * (L[k] - M[k]);
    return b * (1 + delta);
  });
}

/** S6：min-max 无量纲化 */
export function minmax(vec: number[], mins: number[], maxs: number[]): number[] {
  return vec.map((v, j) => {
    const r = maxs[j] - mins[j];
    return r === 0 ? 0 : (v - mins[j]) / r;
  });
}

/** S7：余弦相似度 */
export function cosine(a: number[], b: number[]): number {
  if (a.length !== b.length) throw new Error('vector length mismatch');
  let dot = 0, na = 0, nb = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    na += a[i] * a[i];
    nb += b[i] * b[i];
  }
  const d = Math.sqrt(na) * Math.sqrt(nb);
  return d === 0 ? 0 : dot / d;
}

export interface RecommendResult {
  index: number;
  scores: number[];
  B: number[];
  C: number[];
  C1: number[];
}

/** S1–S8 主流程 */
export function recommend(
  V: number[][],
  L: number[],
  M: number[],
  J: number[][],
  P: number[][],
): RecommendResult {
  if (P.length === 0) throw new Error('P is empty');
  const n1 = V.length;
  const B = timeWeighted(V, n1);          // S2
  const C = envAdjust(B, L, M, J);        // S4

  const q1 = C.length;
  const mins = new Array(q1).fill(Infinity);
  const maxs = new Array(q1).fill(-Infinity);
  for (const row of P) {
    for (let j = 0; j < q1; j++) {
      if (row[j] < mins[j]) mins[j] = row[j];
      if (row[j] > maxs[j]) maxs[j] = row[j];
    }
  }

  const C1 = minmax(C, mins, maxs);       // S6
  const P1 = P.map((row) => minmax(row, mins, maxs));

  const scores = P1.map((row) => cosine(C1, row));  // S7

  let best = 0;
  for (let i = 1; i < scores.length; i++) {
    if (scores[i] > scores[best]) best = i;
  }

  return { index: best, scores, B, C, C1 };  // S8
}

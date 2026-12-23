"""AegisSOC Analytics — Pipeline Executivo de Cibersegurança, SOC 24x7 & LGPD.

Segmento: Cibersegurança Corporativa, Security Operations Center (SOC) &
          Resposta a Incidentes (NIST CSF 2.0 / MITRE ATT&CK / LGPD ANPD).

Regras de Negócio (NIST CSF 2.0 / SANS / ANPD):
    1. MTTD (Mean Time to Detect):
       - <= 15 min: Classe Mundial (NIST Elite)
       - 15 a 45 min: Alerta (Sobrecarga de Triagem)
       - > 45 min: Crítico (Dwell Time Elevado)
    2. MTTR (Mean Time to Respond / Contain):
       - <= 60 min: Contenção Rápida (SLA SOC OK)
       - 60 a 180 min: Atenção (Risco de Movimento Lateral)
       - > 180 min: Crítico (Brecha / Impacto Operacional)
    3. Exposição de Dados & LGPD (ANPD):
       - < 500 registros: Blindado (Zero Violação)
       - 500 a 5.000 registros: Monitoramento DPO
       - > 5.000 registros: Reportável ANPD (Risco de Sanção)

Padrão: PEP 8, tipagem estática, NumPy/Pandas vetorizado, Seaborn (300 DPI)
        e Plotly Dark interativo via CDN.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import sys
from typing import Any, Dict, Tuple

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import plotly.express as px  # noqa: E402
import seaborn as sns  # noqa: E402

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DATASET_PATH = BASE_DIR / "dataset_cybersec_soc_aegissoc.csv"
OUTPUT_DIR = BASE_DIR / "outputs_cybersec_soc"

SEED = 42
NUM_INCIDENTS = 500

MTTD_TARGET_MIN = 15.0
MTTD_CRITICAL_MIN = 45.0
MTTR_TARGET_MIN = 60.0
MTTR_CRITICAL_MIN = 180.0
LGPD_MONITORING_RECORDS = 500
LGPD_REPORTABLE_RECORDS = 5000

CAPEX_SOAR_BRL = 12_500_000.0
CAPEX_EDR_ZEROTRUST_BRL = 24_000_000.0
CAPEX_MFA_PAM_BRL = 9_500_000.0

TIER_MTTD_ELITE = "Classe Mundial (<= 15 min)"
TIER_MTTD_ALERT = "Alerta (15-45 min)"
TIER_MTTD_CRIT = "Crítico (> 45 min)"

TIER_MTTR_FAST = "Contenção Rápida (<= 60 min)"
TIER_MTTR_WARN = "Atenção (60-180 min)"
TIER_MTTR_CRIT = "Crítico (> 180 min)"

TIER_LGPD_SAFE = "Blindado (Zero Violação)"
TIER_LGPD_DPO = "Monitoramento DPO (500-5k)"
TIER_LGPD_ANPD = "Reportável ANPD (> 5k)"

REQUIRED_COLUMNS: Tuple[str, ...] = (
    "incidente_id",
    "vetor_ataque_mitre",
    "unidade_negocio",
    "severidade",
    "possui_edr_xdr_soar",
    "mttd_minutos",
    "tier_mttd",
    "mttr_minutos",
    "tier_mttr",
    "downtime_horas",
    "registros_pii_expostos",
    "tier_risco_lgpd",
    "perda_downtime_brl",
    "custo_forense_recuperacao_brl",
    "risco_multa_lgpd_brl",
    "perda_total_incidente_brl",
    "perda_evitavel_brl",
)


@dataclass(frozen=True)
class VectorConfig:
    """Configuração paramétrica de risco por vetor MITRE ATT&CK."""

    name: str
    weight: float
    edr_base_prob: float
    downtime_rate_per_hour: float
    forensic_base_brl: float
    pii_multiplier: float


@dataclass(frozen=True)
class UnitConfig:
    """Configuração paramétrica por unidade de negócio / ambiente."""

    name: str
    weight: float
    edr_unit_mod: float
    impact_factor: float


ATTACK_VECTORS: Tuple[VectorConfig, ...] = (
    VectorConfig(
        name="Ransomware & Criptografia Lateral (T1486)",
        weight=0.23,
        edr_base_prob=0.34,
        downtime_rate_per_hour=138_000.0,
        forensic_base_brl=380_000.0,
        pii_multiplier=1.35,
    ),
    VectorConfig(
        name="Comprometimento de Credenciais & BEC (T1078)",
        weight=0.24,
        edr_base_prob=0.32,
        downtime_rate_per_hour=86_000.0,
        forensic_base_brl=295_000.0,
        pii_multiplier=1.55,
    ),
    VectorConfig(
        name="Exploração de APIs, Cloud & Zero-Day (T1190)",
        weight=0.20,
        edr_base_prob=0.46,
        downtime_rate_per_hour=108_000.0,
        forensic_base_brl=255_000.0,
        pii_multiplier=1.15,
    ),
    VectorConfig(
        name="Exfiltração de Dados & Insider Threat (T1048)",
        weight=0.17,
        edr_base_prob=0.48,
        downtime_rate_per_hour=64_000.0,
        forensic_base_brl=230_000.0,
        pii_multiplier=1.75,
    ),
    VectorConfig(
        name="Phishing & Malware de Endpoint Contido (T1566)",
        weight=0.16,
        edr_base_prob=0.84,
        downtime_rate_per_hour=32_000.0,
        forensic_base_brl=78_000.0,
        pii_multiplier=0.25,
    ),
)

BUSINESS_UNITS: Tuple[UnitConfig, ...] = (
    UnitConfig(
        name="Sistemas Legados ERP & Rede OT/Industrial",
        weight=0.23,
        edr_unit_mod=-0.22,
        impact_factor=1.34,
    ),
    UnitConfig(
        name="Cloud Híbrida, APIs & Pagamentos Digitais",
        weight=0.24,
        edr_unit_mod=-0.10,
        impact_factor=1.24,
    ),
    UnitConfig(
        name="Sede Corporativa, Finanças & Diretoria (AD/M365)",
        weight=0.20,
        edr_unit_mod=0.02,
        impact_factor=1.00,
    ),
    UnitConfig(
        name="Filiais, Varejo & Pontos de Venda (Endpoints)",
        weight=0.18,
        edr_unit_mod=0.10,
        impact_factor=0.82,
    ),
    UnitConfig(
        name="Ambiente Zero Trust & DevSecOps (Benchmark NIST)",
        weight=0.15,
        edr_unit_mod=0.34,
        impact_factor=0.62,
    ),
)


def classify_mttd_tier(mttd_minutes: float) -> str:
    """Regra 1 (NIST CSF 2.0): Classifica velocidade de detecção (MTTD)."""
    if mttd_minutes <= MTTD_TARGET_MIN:
        return TIER_MTTD_ELITE
    if mttd_minutes <= MTTD_CRITICAL_MIN:
        return TIER_MTTD_ALERT
    return TIER_MTTD_CRIT


def classify_mttr_tier(mttr_minutes: float) -> str:
    """Regra 2 (SLA SOC): Classifica velocidade de contenção (MTTR)."""
    if mttr_minutes <= MTTR_TARGET_MIN:
        return TIER_MTTR_FAST
    if mttr_minutes <= MTTR_CRITICAL_MIN:
        return TIER_MTTR_WARN
    return TIER_MTTR_CRIT


def classify_lgpd_tier(exposed_records: int) -> str:
    """Regra 3 (LGPD/ANPD): Classifica risco regulatório de exposição PII."""
    if exposed_records < LGPD_MONITORING_RECORDS:
        return TIER_LGPD_SAFE
    if exposed_records <= LGPD_REPORTABLE_RECORDS:
        return TIER_LGPD_DPO
    return TIER_LGPD_ANPD


def classify_mttd_tiers(values: pd.Series | np.ndarray) -> np.ndarray:
    """Classificador vetorizado de MTTD segundo o NIST CSF 2.0."""
    arr = np.asarray(values, dtype=float)
    return np.select(
        [arr <= MTTD_TARGET_MIN, arr <= MTTD_CRITICAL_MIN],
        [TIER_MTTD_ELITE, TIER_MTTD_ALERT],
        default=TIER_MTTD_CRIT,
    )


def classify_mttr_tiers(values: pd.Series | np.ndarray) -> np.ndarray:
    """Classificador vetorizado de MTTR segundo o SLA SOC."""
    arr = np.asarray(values, dtype=float)
    return np.select(
        [arr <= MTTR_TARGET_MIN, arr <= MTTR_CRITICAL_MIN],
        [TIER_MTTR_FAST, TIER_MTTR_WARN],
        default=TIER_MTTR_CRIT,
    )


def classify_lgpd_tiers(values: pd.Series | np.ndarray) -> np.ndarray:
    """Classificador vetorizado de risco regulatório LGPD/ANPD."""
    arr = np.asarray(values, dtype=float)
    return np.select(
        [arr < LGPD_MONITORING_RECORDS, arr <= LGPD_REPORTABLE_RECORDS],
        [TIER_LGPD_SAFE, TIER_LGPD_DPO],
        default=TIER_LGPD_ANPD,
    )


def _validate_schema(df: pd.DataFrame) -> None:
    """Valida se todas as 17 colunas canônicas estão presentes."""
    missing = [col for col in REQUIRED_COLUMNS if col not in df.columns]
    if missing:
        cols_str = ", ".join(missing)
        raise ValueError(f"Colunas obrigatórias ausentes: {cols_str}")


def generate_soc_dataset(
    num_incidents: int = NUM_INCIDENTS, seed: int = SEED
) -> pd.DataFrame:
    """Gera base sintética 100% vetorizada no schema canônico de 17 colunas."""
    rng = np.random.default_rng(seed)

    vec_names = np.array([v.name for v in ATTACK_VECTORS], dtype=object)
    vec_weights = np.array([v.weight for v in ATTACK_VECTORS], dtype=float)
    vec_edr = np.array([v.edr_base_prob for v in ATTACK_VECTORS], dtype=float)
    vec_down_rate = np.array(
        [v.downtime_rate_per_hour for v in ATTACK_VECTORS], dtype=float
    )
    vec_forensic = np.array(
        [v.forensic_base_brl for v in ATTACK_VECTORS], dtype=float
    )
    vec_pii = np.array([v.pii_multiplier for v in ATTACK_VECTORS], dtype=float)

    unit_names = np.array([u.name for u in BUSINESS_UNITS], dtype=object)
    unit_weights = np.array([u.weight for u in BUSINESS_UNITS], dtype=float)
    unit_edr = np.array([u.edr_unit_mod for u in BUSINESS_UNITS], dtype=float)
    unit_imp = np.array([u.impact_factor for u in BUSINESS_UNITS], dtype=float)

    v_idx = rng.choice(len(ATTACK_VECTORS), size=num_incidents, p=vec_weights)
    u_idx = rng.choice(len(BUSINESS_UNITS), size=num_incidents, p=unit_weights)

    vec_sel = vec_names[v_idx]
    unit_sel = unit_names[u_idx]
    impact_sel = unit_imp[u_idx]

    edr_prob = np.clip(vec_edr[v_idx] + unit_edr[u_idx], 0.12, 0.93)
    has_edr = rng.random(num_incidents) < edr_prob

    legacy_pen = np.where(
        unit_sel == "Sistemas Legados ERP & Rede OT/Industrial", 24.0, 0.0
    )
    ransom_pen = np.where(
        vec_sel == "Ransomware & Criptografia Lateral (T1486)", 18.0, 0.0
    )

    mttd_min = np.round(
        np.where(
            has_edr,
            5.5 + rng.random(num_incidents) * 11.5,
            42.0 + rng.random(num_incidents) * 68.0 + legacy_pen * 0.45,
        ),
        1,
    )
    mttr_min = np.round(
        np.where(
            has_edr,
            22.0 + rng.random(num_incidents) * 44.0,
            165.0
            + rng.random(num_incidents) * 215.0
            + legacy_pen * 1.4
            + ransom_pen * 1.3,
        ),
        1,
    )

    is_ransom = vec_sel == "Ransomware & Criptografia Lateral (T1486)"
    severity = np.select(
        [
            (mttr_min > MTTR_CRITICAL_MIN) | is_ransom,
            (mttr_min > MTTR_TARGET_MIN) | (mttd_min > MTTD_TARGET_MIN),
        ],
        ["Crítica", "Alta"],
        default="Média",
    )

    downtime_h = np.round(
        np.where(
            has_edr,
            0.2 + rng.random(num_incidents) * 0.8,
            np.maximum(
                2.5,
                (mttr_min / 60.0) * (1.35 + rng.random(num_incidents) * 0.95),
            ),
        ),
        2,
    )
    lateral_factor = np.where(mttr_min > MTTR_CRITICAL_MIN, 2.4, 1.0)
    edr_leak = rng.random(num_incidents) < 0.08
    exposed_records = np.round(
        np.where(
            has_edr,
            np.where(edr_leak, 120.0 + rng.random(num_incidents) * 420.0, 0.0),
            (2400.0 + rng.random(num_incidents) * 9800.0)
            * vec_pii[v_idx]
            * impact_sel
            * lateral_factor,
        )
    ).astype(np.int64)

    downtime_loss = np.round(
        downtime_h
        * vec_down_rate[v_idx]
        * impact_sel
        * np.where(has_edr, 0.55, 1.0)
    ).astype(np.int64)

    forensic_cost = np.round(
        vec_forensic[v_idx]
        * impact_sel
        * np.where(
            has_edr,
            0.14 + rng.random(num_incidents) * 0.12,
            0.95
            + (mttr_min / 240.0) * 0.85
            + rng.random(num_incidents) * 0.25,
        )
    ).astype(np.int64)

    lgpd_risk = np.round(
        np.select(
            [
                exposed_records > LGPD_REPORTABLE_RECORDS,
                exposed_records >= LGPD_MONITORING_RECORDS,
            ],
            [
                180_000.0
                + exposed_records * (14.5 + rng.random(num_incidents) * 6.5),
                28_000.0 + exposed_records * 7.5,
            ],
            default=0.0,
        )
    ).astype(np.int64)

    total_loss = downtime_loss + forensic_cost + lgpd_risk
    is_compliant = (
        has_edr
        & (mttd_min <= MTTD_TARGET_MIN)
        & (mttr_min <= MTTR_TARGET_MIN)
        & (exposed_records < LGPD_MONITORING_RECORDS)
    )
    avoidable_ratio = np.where(is_compliant, 0.0, np.where(has_edr, 0.42, 0.89))
    avoidable_loss = np.round(total_loss * avoidable_ratio).astype(np.int64)

    incident_ids = [f"AEG-{7001 + i}" for i in range(num_incidents)]
    return pd.DataFrame(
        {
            "incidente_id": incident_ids,
            "vetor_ataque_mitre": vec_sel,
            "unidade_negocio": unit_sel,
            "severidade": severity,
            "possui_edr_xdr_soar": has_edr.astype(np.int64),
            "mttd_minutos": mttd_min,
            "tier_mttd": classify_mttd_tiers(mttd_min),
            "mttr_minutos": mttr_min,
            "tier_mttr": classify_mttr_tiers(mttr_min),
            "downtime_horas": downtime_h,
            "registros_pii_expostos": exposed_records,
            "tier_risco_lgpd": classify_lgpd_tiers(exposed_records),
            "perda_downtime_brl": downtime_loss,
            "custo_forense_recuperacao_brl": forensic_cost,
            "risco_multa_lgpd_brl": lgpd_risk,
            "perda_total_incidente_brl": total_loss,
            "perda_evitavel_brl": avoidable_loss,
        }
    )


def load_or_generate_dataset(
    csv_path: Path = DEFAULT_DATASET_PATH,
    num_incidents: int = NUM_INCIDENTS,
    seed: int = SEED,
) -> pd.DataFrame:
    """Carrega o CSV calibrado sem sobrescrevê-lo, ou gera base sintética."""
    path = Path(csv_path)
    if path.exists():
        df = pd.read_csv(path)
        _validate_schema(df)
        return df
    return generate_soc_dataset(num_incidents=num_incidents, seed=seed)


def compute_executive_kpis(df: pd.DataFrame) -> Dict[str, Any]:
    """Calcula os KPIs executivos consolidados do baseline auditado."""
    _validate_schema(df)
    edr_mask = df["possui_edr_xdr_soar"].astype(bool)

    total_loss = float(df["perda_total_incidente_brl"].sum())
    avoidable_loss = float(df["perda_evitavel_brl"].sum())
    avoidable_pct = (avoidable_loss / total_loss) * 100.0 if total_loss else 0.0

    mttd_tiers = df["tier_mttd"].value_counts().to_dict()
    mttr_tiers = df["tier_mttr"].value_counts().to_dict()

    return {
        "n_incidents": int(len(df)),
        "total_loss_brl": round(total_loss),
        "avoidable_loss_brl": round(avoidable_loss),
        "avoidable_pct": round(avoidable_pct, 1),
        "downtime_hours": round(float(df["downtime_horas"].sum()), 2),
        "downtime_loss_brl": round(float(df["perda_downtime_brl"].sum())),
        "forensic_cost_brl": round(
            float(df["custo_forense_recuperacao_brl"].sum())
        ),
        "lgpd_risk_brl": round(float(df["risco_multa_lgpd_brl"].sum())),
        "exposed_pii_records": int(df["registros_pii_expostos"].sum()),
        "anpd_reportable_count": int(
            (df["registros_pii_expostos"] > LGPD_REPORTABLE_RECORDS).sum()
        ),
        "mean_mttd_min": round(float(df["mttd_minutos"].mean()), 1),
        "mean_mttr_min": round(float(df["mttr_minutos"].mean()), 1),
        "mttd_critical_count": int(mttd_tiers.get(TIER_MTTD_CRIT, 0)),
        "mttd_elite_count": int(mttd_tiers.get(TIER_MTTD_ELITE, 0)),
        "mttr_critical_count": int(mttr_tiers.get(TIER_MTTR_CRIT, 0)),
        "mttr_fast_count": int(mttr_tiers.get(TIER_MTTR_FAST, 0)),
        "edr_soar_count": int(edr_mask.sum()),
        "edr_coverage_pct": round(float(edr_mask.mean() * 100.0), 1),
    }


def _aggregate_loss_share(df: pd.DataFrame, group_col: str) -> pd.DataFrame:
    """Agrega perda evitável e participação Pareto por dimensão."""
    total_avoidable = float(df["perda_evitavel_brl"].sum())
    agg = (
        df.groupby(group_col, as_index=False)
        .agg(
            incidentes=("incidente_id", "count"),
            perda_total_brl=("perda_total_incidente_brl", "sum"),
            perda_evitavel_brl=("perda_evitavel_brl", "sum"),
            mttd_medio_min=("mttd_minutos", "mean"),
            mttr_medio_min=("mttr_minutos", "mean"),
        )
        .sort_values("perda_evitavel_brl", ascending=False)
        .reset_index(drop=True)
    )
    agg["share_evitavel_pct"] = (
        (agg["perda_evitavel_brl"] / total_avoidable) * 100.0
        if total_avoidable
        else 0.0
    )
    return agg


def responder_pergunta_1(df: pd.DataFrame) -> Dict[str, pd.DataFrame]:
    """Q1: Concentração Pareto da perda evitável por vetor e ambiente."""
    _validate_schema(df)
    return {
        "by_vector": _aggregate_loss_share(df, "vetor_ataque_mitre"),
        "by_unit": _aggregate_loss_share(df, "unidade_negocio"),
    }


def responder_pergunta_2(df: pd.DataFrame) -> Dict[str, float]:
    """Q2: Efeito causal de EDR/XDR + SOAR e ponto de ruptura MTTR > 180m."""
    _validate_schema(df)
    edr_mask = df["possui_edr_xdr_soar"].astype(bool)
    edr_df = df[edr_mask]
    manual_df = df[~edr_mask]

    fast_df = df[df["mttr_minutos"] <= MTTR_TARGET_MIN]
    slow_df = df[df["mttr_minutos"] > MTTR_CRITICAL_MIN]

    edr_mttd = float(edr_df["mttd_minutos"].mean())
    man_mttd = float(manual_df["mttd_minutos"].mean())
    edr_mttr = float(edr_df["mttr_minutos"].mean())
    man_mttr = float(manual_df["mttr_minutos"].mean())
    edr_cost = float(edr_df["perda_total_incidente_brl"].mean())
    man_cost = float(manual_df["perda_total_incidente_brl"].mean())

    fast_cost = float(fast_df["perda_total_incidente_brl"].mean())
    slow_cost = float(slow_df["perda_total_incidente_brl"].mean())

    return {
        "edr_mttd_mean": round(edr_mttd, 1),
        "manual_mttd_mean": round(man_mttd, 1),
        "mttd_speedup_ratio": round(man_mttd / edr_mttd, 1),
        "edr_mttr_mean": round(edr_mttr, 1),
        "manual_mttr_mean": round(man_mttr, 1),
        "mttr_speedup_ratio": round(man_mttr / edr_mttr, 1),
        "edr_avg_loss_brl": round(edr_cost),
        "manual_avg_loss_brl": round(man_cost),
        "edr_cost_reduction_ratio": round(man_cost / edr_cost, 1),
        "mttr_fast_avg_loss_brl": round(fast_cost),
        "mttr_critical_avg_loss_brl": round(slow_cost),
        "mttr_breakpoint_multiplier": round(slow_cost / fast_cost, 1),
    }


def simulate_secops_4_0(df: pd.DataFrame) -> Dict[str, Any]:
    """Simula de forma vetorizada as 3 alavancas do Plano SecOps 4.0."""
    _validate_schema(df)
    total_capex = CAPEX_SOAR_BRL + CAPEX_EDR_ZEROTRUST_BRL + CAPEX_MFA_PAM_BRL

    mttd = df["mttd_minutos"].to_numpy(dtype=float).copy()
    mttr = df["mttr_minutos"].to_numpy(dtype=float).copy()
    exposed = df["registros_pii_expostos"].to_numpy(dtype=float).copy()
    orig_mttd = mttd.copy()
    orig_mttr = mttr.copy()
    orig_exposed = exposed.copy()

    edr_bool = df["possui_edr_xdr_soar"].astype(bool).to_numpy()
    vec_arr = df["vetor_ataque_mitre"].to_numpy()
    unit_arr = df["unidade_negocio"].to_numpy()

    total_loss = df["perda_total_incidente_brl"].to_numpy(dtype=float)
    avoidable = df["perda_evitavel_brl"].to_numpy(dtype=float)
    safe_total = np.where(total_loss > 0, total_loss, 1.0)
    has_loss = total_loss > 0

    d_av = np.where(
        has_loss,
        avoidable * (df["perda_downtime_brl"].to_numpy(dtype=float) / safe_total),
        0.0,
    )
    f_av = np.where(
        has_loss,
        avoidable
        * (df["custo_forense_recuperacao_brl"].to_numpy(dtype=float) / safe_total),
        0.0,
    )
    l_av = np.where(
        has_loss,
        avoidable
        * (df["risco_multa_lgpd_brl"].to_numpy(dtype=float) / safe_total),
        0.0,
    )

    # Alavanca 1: SOAR + IA
    m1 = (~edr_bool) | (orig_mttd > MTTD_TARGET_MIN)
    mttd = np.where(
        m1, np.maximum(8.5, mttd - np.maximum(0.0, mttd - 11.0) * 0.84), mttd
    )
    mttr = np.where(
        m1, np.maximum(32.0, mttr - np.maximum(0.0, mttr - 48.0) * 0.46), mttr
    )
    sav_d = float(np.where(m1, d_av * 0.36, 0.0).sum())
    sav_f = float(np.where(m1, f_av * 0.34, 0.0).sum())
    sav_l = float(np.where(m1, l_av * 0.28, 0.0).sum())
    d_av = np.where(m1, d_av * 0.64, d_av)
    f_av = np.where(m1, f_av * 0.66, f_av)
    l_av = np.where(m1, l_av * 0.72, l_av)
    exposed = np.where(m1, np.round(exposed * 0.72), exposed)

    # Alavanca 2: EDR/XDR & Microssegmentação Zero Trust
    m2 = (
        (~edr_bool)
        | (orig_mttr > MTTR_TARGET_MIN)
        | (vec_arr == "Ransomware & Criptografia Lateral (T1486)")
        | (unit_arr == "Sistemas Legados ERP & Rede OT/Industrial")
    )
    mttd = np.where(
        m2, np.maximum(8.0, mttd - np.maximum(0.0, mttd - 10.5) * 0.45), mttd
    )
    mttr = np.where(
        m2, np.maximum(28.0, mttr - np.maximum(0.0, mttr - 42.0) * 0.78), mttr
    )
    sav_d += float(np.where(m2, d_av * 0.68, 0.0).sum())
    sav_f += float(np.where(m2, f_av * 0.64, 0.0).sum())
    sav_l += float(np.where(m2, l_av * 0.56, 0.0).sum())
    d_av = np.where(m2, d_av * 0.32, d_av)
    f_av = np.where(m2, f_av * 0.36, f_av)
    l_av = np.where(m2, l_av * 0.44, l_av)
    exposed = np.where(m2, np.round(exposed * 0.38), exposed)

    # Alavanca 3: MFA FIDO2 & Cofre PAM
    is_id = np.isin(
        vec_arr,
        [
            "Comprometimento de Credenciais & BEC (T1078)",
            "Exfiltração de Dados & Insider Threat (T1048)",
        ],
    )
    m3 = is_id | (orig_exposed >= LGPD_MONITORING_RECORDS) | (~edr_bool)
    mttd = np.where(
        m3, np.maximum(8.5, mttd - np.maximum(0.0, mttd - 11.5) * 0.25), mttd
    )
    mttr = np.where(
        m3, np.maximum(30.0, mttr - np.maximum(0.0, mttr - 45.0) * 0.35), mttr
    )
    d_rate = np.where(is_id, 0.58, 0.28)
    f_rate = np.where(is_id, 0.54, 0.26)
    l_rate = np.where(is_id, 0.78, 0.52)
    sav_d += float(np.where(m3, d_av * d_rate, 0.0).sum())
    sav_f += float(np.where(m3, f_av * f_rate, 0.0).sum())
    sav_l += float(np.where(m3, l_av * l_rate, 0.0).sum())
    exposed = np.where(
        m3, np.round(exposed * np.where(is_id, 0.22, 0.48)), exposed
    )

    gross_savings = sav_d + sav_f + sav_l
    net_gain = gross_savings - total_capex
    payback_months = (
        (total_capex / gross_savings) * 12.0 if gross_savings > 0 else 0.0
    )
    roi_multiple = gross_savings / total_capex if total_capex > 0 else 0.0

    baseline_anpd = int((orig_exposed > LGPD_REPORTABLE_RECORDS).sum())
    proj_anpd = int((exposed > LGPD_REPORTABLE_RECORDS).sum())
    anpd_reduction_pct = (
        ((baseline_anpd - proj_anpd) / baseline_anpd) * 100.0
        if baseline_anpd > 0
        else 0.0
    )

    return {
        "projected_mttd_min": round(float(mttd.mean()), 1),
        "projected_mttr_min": round(float(mttr.mean()), 1),
        "projected_anpd_count": proj_anpd,
        "anpd_reduction_pct": round(anpd_reduction_pct, 1),
        "total_capex_brl": round(total_capex),
        "gross_savings_brl": round(gross_savings),
        "net_year1_gain_brl": round(net_gain),
        "payback_months": round(payback_months, 1),
        "roi_multiple": round(roi_multiple, 2),
        "impacted_incidents": int((m1 | m2 | m3).sum()),
    }


def responder_pergunta_3(df: pd.DataFrame) -> Dict[str, Any]:
    """Q3: CAPEX, Payback e ROI do Plano SecOps 4.0 em 12 meses."""
    return simulate_secops_4_0(df)


def build_visual_artifacts(
    df: pd.DataFrame, output_dir: Path = OUTPUT_DIR
) -> Tuple[Path, Path]:
    """Gera painel executivo Seaborn (300 DPI) e mapa Plotly Dark CDN."""
    _validate_schema(df)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    sns.set_theme(style="whitegrid", context="notebook")

    vec_summary = responder_pergunta_1(df)["by_vector"].copy()
    vec_summary["avoidable_m"] = vec_summary["perda_evitavel_brl"] / 1e6
    top2_share = float(vec_summary["share_evitavel_pct"].iloc[:2].sum())
    top2_m = float(vec_summary["perda_evitavel_brl"].iloc[:2].sum() / 1e6)

    fig, axes = plt.subplots(1, 2, figsize=(16, 6.8))
    fig.suptitle(
        "AegisSOC Analytics — Diagnóstico Executivo SOC 24×7, MTTD/MTTR "
        "& Risco Cibernético",
        fontsize=14,
        fontweight="bold",
        y=0.96,
    )

    sns.barplot(
        data=vec_summary,
        y="vetor_ataque_mitre",
        x="avoidable_m",
        hue="vetor_ataque_mitre",
        palette="crest_r",
        legend=False,
        ax=axes[0],
    )
    max_val = float(vec_summary["avoidable_m"].max())
    axes[0].set_xlim(0, max_val * 1.35)
    for idx, row in vec_summary.iterrows():
        axes[0].text(
            row["avoidable_m"] + max_val * 0.02,
            idx,
            f"R$ {row['avoidable_m']:.1f}M ({row['share_evitavel_pct']:.1f}%)",
            va="center",
            ha="left",
            fontsize=9,
            fontweight="bold",
            color="#0F172A",
        )
    axes[0].set_title(
        f"Q1: Perda Evitável por Vetor MITRE ATT&CK\n"
        f"(Top 2 = {top2_share:.1f}% | R$ {top2_m:.1f}M)",
        fontsize=11.5,
        fontweight="bold",
        pad=10,
    )
    axes[0].set_xlabel("Perda Evitável Anual (R$ Milhões)")
    axes[0].set_ylabel("")
    axes[0].tick_params(axis="y", labelsize=9.5)

    df_plot = df.copy()
    df_plot["Arquitetura"] = np.where(
        df_plot["possui_edr_xdr_soar"].astype(bool),
        "EDR/XDR + SOAR",
        "SIEM Manual N1",
    )
    sns.scatterplot(
        data=df_plot,
        x="mttd_minutos",
        y="mttr_minutos",
        hue="Arquitetura",
        palette={"EDR/XDR + SOAR": "#06b6d4", "SIEM Manual N1": "#f43f5e"},
        alpha=0.78,
        s=42,
        ax=axes[1],
    )
    axes[1].axvline(MTTD_TARGET_MIN, color="#10b981", ls="--", lw=1.4)
    axes[1].axhline(MTTR_TARGET_MIN, color="#f59e0b", ls="--", lw=1.4)
    axes[1].text(
        MTTD_TARGET_MIN + 1.8,
        120,
        "Meta MTTD <= 15m",
        fontsize=8.5,
        color="#047857",
        fontweight="bold",
        va="center",
        bbox={
            "boxstyle": "round,pad=0.2",
            "fc": "white",
            "ec": "none",
            "alpha": 0.90,
        },
    )
    axes[1].text(
        118,
        MTTR_TARGET_MIN + 8,
        "Meta MTTR <= 60m",
        fontsize=8.5,
        color="#b45309",
        fontweight="bold",
        ha="right",
        bbox={"boxstyle": "round,pad=0.2", "fc": "white", "ec": "none", "alpha": 0.85},
    )
    axes[1].set_title(
        "Q2: Efeito Causal de EDR/XDR + SOAR\nsobre MTTD × MTTR (NIST CSF 2.0)",
        fontsize=11.5,
        fontweight="bold",
        pad=10,
    )
    axes[1].set_xlabel("MTTD — Tempo Médio de Detecção (min)")
    axes[1].set_ylabel("MTTR — Tempo Médio de Contenção (min)")
    axes[1].legend(
        title="Arquitetura",
        loc="upper left",
        frameon=True,
        facecolor="white",
        framealpha=0.92,
    )

    for ax in axes:
        sns.despine(ax=ax, top=True, right=True)
    fig.tight_layout(rect=[0, 0, 1, 0.91])
    png_path = out / "aegissoc_diagnostico_executivo_300dpi.png"
    fig.savefig(png_path, dpi=300, bbox_inches="tight")
    plt.close(fig)

    fig_plotly = px.scatter(
        df_plot,
        x="mttd_minutos",
        y="mttr_minutos",
        size="perda_total_incidente_brl",
        color="Arquitetura",
        hover_name="incidente_id",
        hover_data={
            "vetor_ataque_mitre": True,
            "unidade_negocio": True,
            "registros_pii_expostos": ":,",
            "perda_evitavel_brl": ":,.0f",
        },
        color_discrete_map={
            "EDR/XDR + SOAR": "#06b6d4",
            "SIEM Manual N1": "#f43f5e",
        },
        template="plotly_dark",
        title=(
            "AegisSOC — Mapa Interativo de Risco Cibernético "
            "(500 Incidentes)"
        ),
        labels={
            "mttd_minutos": "MTTD — Tempo Médio de Detecção (min)",
            "mttr_minutos": "MTTR — Tempo Médio de Contenção (min)",
            "perda_total_incidente_brl": "Perda Total (R$)",
        },
    )
    fig_plotly.add_vline(
        x=MTTD_TARGET_MIN,
        line_dash="dash",
        line_color="#10b981",
        annotation_text="Meta MTTD <= 15 min",
        annotation_position="top left",
    )
    fig_plotly.add_hline(
        y=MTTR_TARGET_MIN,
        line_dash="dash",
        line_color="#f59e0b",
        annotation_text="Meta MTTR <= 60 min",
        annotation_position="bottom right",
    )
    fig_plotly.update_layout(
        margin={"l": 60, "r": 40, "t": 70, "b": 60},
        legend={"orientation": "h", "yanchor": "bottom", "y": 1.01, "x": 0.0},
    )
    html_path = out / "aegissoc_mapa_risco_interativo.html"
    fig_plotly.write_html(str(html_path), include_plotlyjs="cdn")

    return png_path, html_path


def _configure_stdout_utf8() -> None:
    """Garante saída UTF-8 segura em consoles Windows."""
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if callable(reconfigure):
        reconfigure(encoding="utf-8", errors="replace")


def run_pipeline(
    csv_path: Path = DEFAULT_DATASET_PATH,
    output_dir: Path = OUTPUT_DIR,
) -> Dict[str, Any]:
    """Executa auditoria SOC completa preservando o CSV calibrado."""
    _configure_stdout_utf8()

    df = load_or_generate_dataset(csv_path=csv_path)
    kpis = compute_executive_kpis(df)
    q1 = responder_pergunta_1(df)
    q2 = responder_pergunta_2(df)
    q3 = responder_pergunta_3(df)
    png_path, html_path = build_visual_artifacts(df, output_dir=output_dir)

    by_vec = q1["by_vector"]
    by_unit = q1["by_unit"]

    print("=" * 80)
    print(
        "AEGISSOC ANALYTICS — GOVERNANÇA SOC 24x7, MTTD/MTTR & "
        "MITIGAÇÃO LGPD"
    )
    print("=" * 80)
    print(
        f"Incidentes:           {kpis['n_incidents']} | "
        f"Cobertura EDR/SOAR: {kpis['edr_soar_count']}/{kpis['n_incidents']} "
        f"({kpis['edr_coverage_pct']:.1f}%)"
    )
    print(
        f"Perda Total:          R$ {kpis['total_loss_brl'] / 1e6:.2f}M | "
        f"Evitável: R$ {kpis['avoidable_loss_brl'] / 1e6:.2f}M "
        f"({kpis['avoidable_pct']:.1f}%)"
    )
    print(
        f"MTTD / MTTR Médio:    {kpis['mean_mttd_min']:.1f} min / "
        f"{kpis['mean_mttr_min']:.1f} min | "
        f"ANPD (>5k PII): {kpis['anpd_reportable_count']}"
    )
    print("-" * 80)
    print(
        f"Q1 Top 2 Vetores:     "
        f"{by_vec['share_evitavel_pct'].iloc[:2].sum():.1f}% "
        f"(R$ {by_vec['perda_evitavel_brl'].iloc[:2].sum() / 1e6:.2f}M)"
    )
    print(
        f"Q1 Top 2 Ambientes:   "
        f"{by_unit['share_evitavel_pct'].iloc[:2].sum():.1f}% "
        f"(R$ {by_unit['perda_evitavel_brl'].iloc[:2].sum() / 1e6:.2f}M)"
    )
    print(
        f"Q2 EDR vs Manual:     MTTD {q2['edr_mttd_mean']:.1f} vs "
        f"{q2['manual_mttd_mean']:.1f}m ({q2['mttd_speedup_ratio']:.1f}x) | "
        f"MTTR {q2['edr_mttr_mean']:.1f} vs {q2['manual_mttr_mean']:.1f}m "
        f"({q2['mttr_speedup_ratio']:.1f}x) | "
        f"Custo {q2['edr_cost_reduction_ratio']:.1f}x menor"
    )
    print(
        f"Q2 Ruptura MTTR>180m: "
        f"R$ {q2['mttr_critical_avg_loss_brl'] / 1e6:.2f}M vs "
        f"R$ {q2['mttr_fast_avg_loss_brl'] / 1e3:.1f}k "
        f"({q2['mttr_breakpoint_multiplier']:.1f}x)"
    )
    print("-" * 80)
    print(
        f"Q3 Plano SecOps 4.0 ({q3['impacted_incidents']} incidentes | "
        f"CAPEX R$ {q3['total_capex_brl'] / 1e6:.2f}M):"
    )
    print(
        f"   MTTD {q3['projected_mttd_min']:.1f} min | "
        f"MTTR {q3['projected_mttr_min']:.1f} min | "
        f"ANPD {q3['projected_anpd_count']} (-{q3['anpd_reduction_pct']:.1f}%)"
    )
    print(
        f"   Economia R$ {q3['gross_savings_brl'] / 1e6:.2f}M | "
        f"Líquido R$ {q3['net_year1_gain_brl'] / 1e6:.2f}M | "
        f"Payback {q3['payback_months']:.1f}m | ROI {q3['roi_multiple']:.2f}x"
    )
    print("-" * 80)
    print(f"Artefatos: {png_path.name} | {html_path.name}")
    print("=" * 80)

    return {
        "kpis": kpis,
        "q1": q1,
        "q2": q2,
        "q3": q3,
        "artifacts": (png_path, html_path),
    }


if __name__ == "__main__":
    run_pipeline()

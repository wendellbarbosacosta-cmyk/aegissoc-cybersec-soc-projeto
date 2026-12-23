"""Testes unitários e de integridade analítica do AegisSOC Analytics."""

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from pipeline_cybersec_soc_analytics import (
    DEFAULT_DATASET_PATH,
    REQUIRED_COLUMNS,
    build_visual_artifacts,
    classify_lgpd_tiers,
    classify_mttd_tiers,
    classify_mttr_tiers,
    compute_executive_kpis,
    generate_soc_dataset,
    load_or_generate_dataset,
    responder_pergunta_1,
    responder_pergunta_2,
    simulate_secops_4_0,
)


@pytest.fixture(scope="module")
def calibrated_df() -> pd.DataFrame:
    """Carrega uma única vez a base calibrada de 500 incidentes."""
    return load_or_generate_dataset(DEFAULT_DATASET_PATH)


def test_load_calibrated_csv_schema_and_integrity(
    calibrated_df: pd.DataFrame,
) -> None:
    """Valida contagem, schema canônico de 17 colunas, nulos e chave única."""
    assert len(calibrated_df) == 500
    assert tuple(calibrated_df.columns) == REQUIRED_COLUMNS
    assert int(calibrated_df.isna().sum().sum()) == 0
    assert calibrated_df["incidente_id"].nunique() == 500


def test_mathematical_loss_identity(calibrated_df: pd.DataFrame) -> None:
    """Garante identidade exata entre perda total e soma dos 3 vetores."""
    components_sum = (
        calibrated_df["perda_downtime_brl"]
        + calibrated_df["custo_forense_recuperacao_brl"]
        + calibrated_df["risco_multa_lgpd_brl"]
    )
    max_diff = int(
        (calibrated_df["perda_total_incidente_brl"] - components_sum)
        .abs()
        .max()
    )
    assert max_diff == 0


def test_tier_classifications_match_csv(calibrated_df: pd.DataFrame) -> None:
    """Valida 100% de aderência dos classificadores vetorizados ao CSV."""
    mttd_ok = (
        calibrated_df["tier_mttd"].to_numpy()
        == classify_mttd_tiers(calibrated_df["mttd_minutos"])
    )
    mttr_ok = (
        calibrated_df["tier_mttr"].to_numpy()
        == classify_mttr_tiers(calibrated_df["mttr_minutos"])
    )
    lgpd_ok = (
        calibrated_df["tier_risco_lgpd"].to_numpy()
        == classify_lgpd_tiers(calibrated_df["registros_pii_expostos"])
    )
    assert bool(mttd_ok.all())
    assert bool(mttr_ok.all())
    assert bool(lgpd_ok.all())


def test_executive_kpis_baseline_accuracy(calibrated_df: pd.DataFrame) -> None:
    """Confirma KPIs executivos contra o baseline auditado."""
    kpis = compute_executive_kpis(calibrated_df)
    assert kpis["total_loss_brl"] / 1e6 == pytest.approx(641.20, abs=0.05)
    assert kpis["avoidable_loss_brl"] / 1e6 == pytest.approx(559.75, abs=0.05)
    assert kpis["avoidable_pct"] == pytest.approx(87.3, abs=0.1)
    assert kpis["mean_mttd_min"] == pytest.approx(48.5, abs=0.1)
    assert kpis["mean_mttr_min"] == pytest.approx(179.0, abs=0.1)
    assert kpis["anpd_reportable_count"] == 262
    assert kpis["edr_coverage_pct"] == pytest.approx(45.8, abs=0.1)


def test_q1_pareto_concentration_vector_and_unit(
    calibrated_df: pd.DataFrame,
) -> None:
    """Valida concentração Pareto nas Top 2 ameaças e Top 2 ambientes."""
    q1 = responder_pergunta_1(calibrated_df)
    by_vec = q1["by_vector"]
    by_unit = q1["by_unit"]

    assert by_vec["share_evitavel_pct"].iloc[:2].sum() == pytest.approx(
        62.7, abs=0.2
    )
    assert "Ransomware" in str(by_vec["vetor_ataque_mitre"].iloc[0])
    assert "Credenciais" in str(by_vec["vetor_ataque_mitre"].iloc[1])

    assert by_unit["share_evitavel_pct"].iloc[:2].sum() == pytest.approx(
        66.2, abs=0.2
    )
    assert "Sistemas Legados ERP" in str(by_unit["unidade_negocio"].iloc[0])
    assert "Cloud Híbrida" in str(by_unit["unidade_negocio"].iloc[1])


def test_q2_causal_edr_and_mttr_breakpoint(
    calibrated_df: pd.DataFrame,
) -> None:
    """Valida efeito causal EDR/SOAR e ponto de ruptura MTTR > 180 min."""
    q2 = responder_pergunta_2(calibrated_df)
    assert q2["mttd_speedup_ratio"] > 6.0
    assert q2["mttr_speedup_ratio"] > 6.0
    assert q2["edr_cost_reduction_ratio"] > 30.0
    assert q2["mttr_breakpoint_multiplier"] > 30.0


def test_q3_vectorized_secops_simulation_targets_and_roi(
    calibrated_df: pd.DataFrame,
) -> None:
    """Valida metas NIST/SOC, redução ANPD e retorno do Plano SecOps 4.0."""
    sim = simulate_secops_4_0(calibrated_df)
    assert sim["impacted_incidents"] == 433
    assert sim["total_capex_brl"] == 46_000_000
    assert sim["projected_mttd_min"] <= 15.0
    assert sim["projected_mttd_min"] == pytest.approx(13.2, abs=0.1)
    assert sim["projected_mttr_min"] <= 60.0
    assert sim["projected_mttr_min"] == pytest.approx(52.9, abs=0.1)
    assert sim["projected_anpd_count"] == 20
    assert sim["gross_savings_brl"] / 1e6 == pytest.approx(486.24, abs=0.5)
    assert sim["payback_months"] == pytest.approx(1.1, abs=0.1)
    assert sim["roi_multiple"] == pytest.approx(10.57, abs=0.05)


def test_vectorized_generator_schema_and_determinism() -> None:
    """Verifica determinismo e integridade do gerador sintético vetorizado."""
    df_a = generate_soc_dataset(num_incidents=120, seed=7)
    df_b = generate_soc_dataset(num_incidents=120, seed=7)

    assert len(df_a) == 120
    assert tuple(df_a.columns) == REQUIRED_COLUMNS
    assert int(df_a.isna().sum().sum()) == 0
    pd.testing.assert_frame_equal(df_a, df_b)

    diff = (
        df_a["perda_total_incidente_brl"]
        - (
            df_a["perda_downtime_brl"]
            + df_a["custo_forense_recuperacao_brl"]
            + df_a["risco_multa_lgpd_brl"]
        )
    ).abs()
    assert int(diff.max()) == 0


def test_simulation_handles_int64_edr_column_safely(
    calibrated_df: pd.DataFrame,
) -> None:
    """Garante paridade entre possui_edr_xdr_soar int64 e bool."""
    df_int = calibrated_df.copy()
    df_bool = calibrated_df.copy()
    df_int["possui_edr_xdr_soar"] = df_int["possui_edr_xdr_soar"].astype(
        np.int64
    )
    df_bool["possui_edr_xdr_soar"] = df_bool["possui_edr_xdr_soar"].astype(bool)

    assert simulate_secops_4_0(df_int) == simulate_secops_4_0(df_bool)


def test_build_visual_artifacts_creates_png_and_cdn_html(
    calibrated_df: pd.DataFrame, tmp_path: Path
) -> None:
    """Confirma geração do PNG 300 DPI e HTML Plotly CDN em pasta isolada."""
    png_path, html_path = build_visual_artifacts(
        calibrated_df, output_dir=tmp_path
    )
    assert png_path.exists() and png_path.stat().st_size > 1_000
    assert html_path.exists() and html_path.stat().st_size > 1_000
    assert html_path.stat().st_size < 300_000
    assert "cdn.plot.ly" in html_path.read_text(encoding="utf-8")

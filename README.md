# AegisSOC Analytics — Governança de SOC 24×7, MTTD/MTTR & Mitigação de Risco LGPD

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Pandas](https://img.shields.io/badge/Pandas-2.1%2B-150458?style=for-the-badge&logo=pandas&logoColor=white)](https://pandas.pydata.org/)
[![Seaborn](https://img.shields.io/badge/Seaborn-0.13%2B-4C72B0?style=for-the-badge)](https://seaborn.pydata.org/)
[![Plotly](https://img.shields.io/badge/Plotly-5.18%2B-3F4F75?style=for-the-badge&logo=plotly&logoColor=white)](https://plotly.com/)
[![Frameworks](https://img.shields.io/badge/NIST%20CSF%202.0-MITRE%20ATT%26CK%20%7C%20LGPD-6366F1?style=for-the-badge)](#2-regras-de-negócio--frameworks-de-governança)
[![PEP 8](https://img.shields.io/badge/PEP%208-Compliant-10B981?style=for-the-badge)](#auditoria-e-certificação-técnica)
[![Pytest](https://img.shields.io/badge/Pytest-10%2F10%20Passed-16A34A?style=for-the-badge&logo=pytest&logoColor=white)](tests/test_cybersec_soc_analytics.py)
[![CI Pipeline](https://github.com/wendellbarbosacosta-cmyk/aegissoc-cybersec-soc-projeto/actions/workflows/ci.yml/badge.svg?style=for-the-badge)](https://github.com/wendellbarbosacosta-cmyk/aegissoc-cybersec-soc-projeto/actions/workflows/ci.yml)

---

## 1. Contexto do Problema de Negócio

Na auditoria de **500 incidentes críticos escalados ao SOC (`AEG-7001` a `AEG-7500`)** ao longo de 12 meses, a operação acumulou **R$ 641,20M em perdas cibernéticas totais**, das quais **R$ 559,75M (87,3%) são perdas evitáveis** distribuídas em três vetores financeiros:

- **Parada Operacional (Downtime — 2.567 horas):** `R$ 277,62M`
- **Resposta Forense, Recuperação & Remediação:** `R$ 192,82M`
- **Risco Regulatório LGPD/ANPD & Multas Contratuais:** `R$ 170,76M` (`6,93 milhões` de registros PII expostos; `262` incidentes reportáveis à ANPD)

---

## 2. Regras de Negócio & Frameworks de Governança

| Regra de Governança | Métrica | Classe Mundial / Blindado | Zona de Alerta / Atenção | Zona Crítica |
| :--- | :--- | :--- | :--- | :--- |
| **Regra 1 — Detecção (NIST)** | **MTTD** *(min)* | `<= 15,0 min` *(NIST Elite)* | `15,1 a 45,0 min` *(Sobrecarga)* | `> 45,0 min` *(Dwell Time Alto)* |
| **Regra 2 — Contenção (SOC)** | **MTTR** *(min)* | `<= 60,0 min` *(SLA SOC OK)* | `60,1 a 180,0 min` *(Risco Lateral)* | `> 180,0 min` *(Brecha Operacional)* |
| **Regra 3 — Exposição LGPD** | **Registros PII** | `< 500 registros` *(Zero Violação)* | `500 a 5.000` *(Auditoria DPO)* | `> 5.000` *(Reportável ANPD)* |

---

## 3. KPIs Principais Analisados (Baseline Auditado)

| KPI Executivo | Baseline Atual | Meta de Mercado | Status / Diagnóstico |
| :--- | :---: | :---: | :--- |
| **MTTD Médio (Detecção)** | **48,5 min** | `<= 15,0 min` | `260` críticos (`> 45 min`) vs `192` NIST Elite |
| **MTTR Médio (Contenção)** | **179,0 min** | `<= 60,0 min` | `264` críticos (`> 180 min`) vs `197` SLA OK |
| **Perda Evitável Anual** | **R$ 559,75M** | Redução `>= 80%` | `87,3%` da perda total de `R$ 641,20M` |
| **Incidentes Reportáveis ANPD** | **262 casos** | `< 25 casos/ano` | `6,93M` de registros PII expostos |
| **Cobertura EDR/XDR + SOAR** | **45,8%** *(229/500)* | `>= 90%` | `54,2%` operam sob triagem manual SIEM N1 |

---

## 4. Principais Insights Visuais & Storytelling (3 Perguntas Críticas)

### Pergunta Crítica 1 (Q1): Onde está concentrada a perda evitável de R$ 559,75M?
- **Top 2 Vetores MITRE ATT&CK = 62,7% (`R$ 350,81M`):** `Ransomware & Criptografia Lateral (T1486)` (`R$ 217,95M` • `38,9%`) + `Comprometimento de Credenciais & BEC (T1078)` (`R$ 132,86M` • `23,7%`).
- **Top 2 Ambientes Corporativos = 66,2% (`R$ 370,34M`):** `Sistemas Legados ERP & Rede OT/Industrial` (`R$ 207,67M` • `37,1%`) + `Cloud Híbrida, APIs & Pagamentos Digitais` (`R$ 162,67M` • `29,1%`).

### Pergunta Crítica 2 (Q2): Qual o efeito causal de EDR/XDR + SOAR e onde ocorre o ponto de ruptura do MTTR?
- **EDR/XDR + SOAR vs SIEM Manual N1:** MTTD cai de `79,9 min` para **`11,3 min`** (`7,1x` mais rápido), MTTR cai de `293,1 min` para **`44,0 min`** (`6,7x` mais rápido) e o custo médio por incidente cai de `R$ 2,31M` para **`R$ 63,0 mil`** (**`36,7x`** menor).
- **Ponto de Ruptura (`MTTR > 180 min`):** Quando a contenção ultrapassa 3 horas, o prejuízo médio por incidente salta de `R$ 63,5 mil` para **`R$ 2,34M`** (**`36,9x`** maior).

![Diagnóstico Executivo AegisSOC — Q1 e Q2](outputs_cybersec_soc/aegissoc_diagnostico_executivo_300dpi.png)

### Pergunta Crítica 3 (Q3): Qual o CAPEX, Payback e ROI do "Plano SecOps 4.0" em 12 meses?
- **3 Alavancas Integradas (`433` incidentes impactados):** SOAR + IA (`R$ 12,5M`) + EDR/XDR & Microssegmentação Zero Trust (`R$ 24,0M`) + MFA FIDO2 & Cofre PAM (`R$ 9,5M`) = **CAPEX Total `R$ 46,00M`**.
- **Resultado Ano 1:** MTTD **`13,2 min`** (`<= 15 min`), MTTR **`52,9 min`** (`<= 60 min`), reportáveis ANPD caem de `262` para **`20`** (`-92,4%`), Economia Anual Bruta **`R$ 486,24M`**, Ganho Líquido **`R$ 440,24M`**, Payback **`1,1 mês`** e ROI **`10,57x`**.

Explorar visualização interativa (Plotly Dark + CDN): [aegissoc_mapa_risco_interativo.html](outputs_cybersec_soc/aegissoc_mapa_risco_interativo.html)

---

## 5. Como Executar Localmente

```bash
git clone https://github.com/wendellbarbosacosta-cmyk/aegissoc-cybersec-soc-projeto.git
cd aegissoc-cybersec-soc-projeto

# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate

# Windows (PowerShell)
# python -m venv .venv
# .\.venv\Scripts\Activate.ps1

pip install -r requirements.txt
pytest -v
python pipeline_cybersec_soc_analytics.py
```

**Artefatos gerados em `outputs_cybersec_soc/`:**
- `aegissoc_diagnostico_executivo_300dpi.png` (Seaborn 300 DPI — Q1 & Q2)
- `aegissoc_mapa_risco_interativo.html` (Plotly Dark interativo via CDN — 500 incidentes)

**Base calibrada preservada na raiz:**
- `dataset_cybersec_soc_aegissoc.csv` (500 incidentes, 17 colunas, 0 nulos — nunca sobrescrita pelo pipeline)

---

## 6. Próximos Passos — Fase 2 (Roadmap de Evolução)

1. **Integração em Tempo Real com SIEM/SOAR:** Conexão via API REST com Microsoft Sentinel, Splunk SOAR ou Chronicle SecOps para telemetria contínua de MTTD/MTTR.
2. **Modelagem Preditiva UEBA (Machine Learning):** Detecção antecipada de movimentação lateral em identidade (AD/Okta) antes que o MTTR cruze 60 minutos.
3. **Quantificação Estocástica FAIR (Monte Carlo):** Estimativa probabilística de Cyber VaR (10.000 cenários) para comitês de risco e apólices de Seguro Cyber.
4. **Breach & Attack Simulation (BAS) Contínuo:** Testes semanais automatizados mapeados à matriz MITRE ATT&CK (T1486, T1078, T1190).

---

## Auditoria e Certificação Técnica

Auditoria técnica concluída em **23/12/2026** com as seguintes validações e melhorias aplicadas:
- **Alinhamento de schema canônico:** todas as 17 colunas em inglês do script original foram sincronizadas ao schema em português do CSV calibrado (`dataset_cybersec_soc_aegissoc.csv`, 500 incidentes, 0 nulos, identidade financeira exata com erro máximo `0`).
- **Preservação do CSV calibrado:** adicionada `load_or_generate_dataset()`, evitando sobrescrita ou duplicação da base auditável.
- **Vetorização completa (NumPy/Pandas):** removidos `DeterministicLcg`, `_pick_weighted`, loop gerador e `itertuples()` da simulação SecOps 4.0, substituídos por operações vetorizadas e seguras para colunas `int64` (`0/1`) via `.astype(bool)`.
- **Robustez visual e CLI:** backend headless `matplotlib.use("Agg")`, proteção UTF-8 no `stdout`, rótulos ajustados sem sobreposição em 300 DPI e Plotly Dark leve com `include_plotlyjs="cdn"`.
- **Qualidade automatizada:** suíte com **10 testes unitários Pytest (10/10 aprovados)** cobrindo integridade de schema, identidades financeiras, classificadores de tier, KPIs, Q1/Q2/Q3, determinismo e exportação visual, integrada ao **GitHub Actions CI**.

---

## Autor

**Wendell Barbosa Costa**  
Data Analyst  
GitHub: [@wendellbarbosacosta-cmyk](https://github.com/wendellbarbosacosta-cmyk)

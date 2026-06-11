# AWS AIOps Insights Dashboard

Initial Python Streamlit skeleton for an AWS AIOps dashboard focused on EC2, CloudWatch, CloudTrail, root-cause analysis, AI-generated explanations, and remediation recommendations.

## Project Structure

```text
.
├── app.py
├── ai/
├── collectors/
├── rca/
├── remediation/
├── requirements.txt
├── .env.example
└── README.md
```

## Setup

1. Create and activate a virtual environment.
2. Install dependencies:

```bash
pip install -r requirements.txt
```

3. Copy `.env.example` to `.env` and fill in local configuration values. Do not commit real secrets.

## Run

```bash
streamlit run app.py
```

## Notes

- `app.py` currently renders placeholder UI and local sample data only.
- AWS collectors are scaffolded but not invoked by the Streamlit app yet.
- AI client code is placeholder-safe and does not require a real API key until wired into a workflow.

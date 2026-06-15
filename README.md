# AWS AIOps Insights Dashboard

A live AWS infrastructure monitoring and AI-assisted root cause analysis dashboard built with **Streamlit, Boto3, CloudWatch, CloudTrail, CloudWatch Logs, and OpenRouter**.

The dashboard continuously monitors EC2 infrastructure, displays historical metrics and operational event feeds, correlates the current EC2 state with CloudTrail lifecycle actions, and invokes AI only when the user explicitly requests analysis.

---

## Project Overview

This project is designed as a reusable AWS AIOps platform.

The infrastructure being monitored can vary by project. The dashboard remains the operational layer and can later be extended to support telecom, 5G, data platforms, microservices, ECS, EKS, Lambda, RDS, load balancers, and other AWS workloads.

The current implementation focuses on EC2.

### Core operating model

```text
DescribeInstances
    → What is the current EC2 state?

CloudTrail
    → Who changed it, when, and through which AWS API action?

CloudWatch
    → What happened to performance and infrastructure health?

CloudWatch Logs
    → What errors, warnings, and application events occurred?

Rule Engine
    → What can be determined without AI?

OpenRouter AI
    → Analyze the curated telemetry feed and generate RCA on demand.
```

AI does not replace AWS telemetry. AWS remains the source of truth.

---

## Key Features

- Live EC2 state monitoring
- Automatic dashboard refresh
- Historical CloudWatch metrics
- CloudTrail management-event feed
- Explicit EC2 lifecycle-event correlation
- CloudWatch Logs Insights feed
- Rule-based health scoring
- Rule-based RCA findings
- On-demand OpenRouter analysis
- Selectable OpenRouter model
- Custom OpenRouter model ID support
- Structured AI RCA output
- Local incident-report storage
- Downloadable JSON RCA reports
- Environment-based configuration
- Read-only IAM design
- No automatic remediation

---

## Current AWS Coverage

### EC2 resource metadata

The dashboard retrieves:

- Instance ID
- Name
- Current state
- Instance type
- Private and public IP addresses
- VPC
- Subnet
- Availability Zone
- Architecture
- Platform
- Security groups

### CloudWatch metrics

The current EC2 metrics include:

- `CPUUtilization`
- `NetworkIn`
- `NetworkOut`
- `StatusCheckFailed`
- `StatusCheckFailed_Instance`
- `StatusCheckFailed_System`

Memory and disk metrics can be added later through the CloudWatch Agent.

### CloudTrail events

The dashboard retrieves general management events and explicitly queries EC2 lifecycle events.

Lifecycle events include:

- `RunInstances`
- `StartInstances`
- `StopInstances`
- `RebootInstances`
- `TerminateInstances`

Other operational events include:

- Security-group modifications
- Route-table changes
- Network-interface changes
- IAM instance-profile changes
- Subnet and VPC changes
- Load-balancer target changes
- Systems Manager actions
- Tag changes

### CloudWatch Logs

The dashboard can:

- List available CloudWatch log groups
- Allow the user to select log groups
- Query recent logs through CloudWatch Logs Insights
- Display timestamp, log stream, message, and derived severity
- Send only relevant logs to the AI analysis layer

---

## Lifecycle Correlation

The dashboard intentionally separates current state from historical cause.

Example:

```text
DescribeInstances:
state = stopped

CloudTrail:
eventName = StopInstances
eventTime = 2026-06-14T19:58:42Z
actor = IAM user or role
sourceIPAddress = initiating source
```

This produces a high-confidence finding:

```text
The instance is currently stopped, and CloudTrail recorded
a matching StopInstances action.
```

If the EC2 state is stopped but no CloudTrail lifecycle event is available, the dashboard reports that the state is confirmed but the actor and initiating action are not yet confirmed.

This avoids unsupported RCA claims.

---

## AI Analysis Design

The AI is invoked only when the user clicks:

```text
Analyze Feed
```

The OpenRouter model receives a curated telemetry package containing:

- EC2 resource context
- Current health score
- Metric summaries
- Recent CloudTrail events
- Explicit lifecycle events
- Rule-based findings
- Relevant CloudWatch log records
- Feed timestamps
- Known evidence limitations

The AI does not receive every raw datapoint or unlimited log history.

This keeps the analysis:

- Faster
- Cheaper
- More focused
- Less prone to hallucination
- Easier to audit

---

## AI RCA Output

The AI returns structured JSON with:

- Incident summary
- Current health status
- Affected resource
- Most likely root cause
- Root-cause determination
- Confidence score
- Detected anomalies
- Supporting evidence
- Incident timeline
- Possible impact
- Immediate remediation
- Approval requirements
- Long-term prevention
- Missing evidence
- Analyst notes

---

## Architecture

```text
AWS Account
│
├── EC2
│   └── DescribeInstances
│
├── CloudWatch
│   └── Metrics
│
├── CloudTrail
│   ├── General management events
│   └── EC2 lifecycle events
│
├── CloudWatch Logs
│   └── Logs Insights queries
│
└── Streamlit Dashboard
    ├── Live resource state
    ├── Historical metric charts
    ├── CloudTrail feed
    ├── Lifecycle correlation
    ├── CloudWatch Logs feed
    ├── Health score
    ├── Rule-based RCA
    └── On-demand OpenRouter analysis
```

---

## Project Structure

```text
aws-aiops-insights-dashboard/
│
├── app.py
├── requirements.txt
├── README.md
├── .env
├── .env.example
├── .gitignore
│
├── ai/
│   ├── __init__.py
│   ├── ai_client.py
│   └── prompt_builder.py
│
├── collectors/
│   ├── __init__.py
│   ├── ec2_collector.py
│   ├── cloudwatch_collector.py
│   ├── cloudtrail_collector.py
│   └── logs_collector.py
│
├── rca/
│   ├── __init__.py
│   ├── feed_builder.py
│   ├── health_score.py
│   ├── incident_store.py
│   └── rules_engine.py
│
├── remediation/
│   └── __init__.py
│
└── incidents/
    └── generated_rca_reports/
```

---

## Prerequisites

- Windows, macOS, or Linux
- Python 3.10 or newer
- AWS account
- AWS access key for a read-only IAM user or role
- OpenRouter API key
- At least one EC2 instance to monitor
- Optional CloudWatch log groups

The current development setup has been tested with Python 3.13.

---

## Installation

### 1. Clone the repository

```bash
git clone <your-repository-url>
cd aws-aiops-insights-dashboard
```

### 2. Create a virtual environment

Windows CMD:

```cmd
py -3.13 -m venv venv
venv\Scripts\activate
```

PowerShell:

```powershell
py -3.13 -m venv venv
venv\Scripts\Activate.ps1
```

macOS or Linux:

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies

```cmd
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### 4. Validate the environment

```cmd
python -m compileall app.py ai collectors rca
```

---

## Requirements

```txt
streamlit
streamlit-autorefresh
boto3
botocore
pandas
plotly
python-dotenv
openai
```

The `openai` package is used as an OpenAI-compatible client for OpenRouter.

---

## Environment Configuration

Create a `.env` file in the repository root:

```env
AWS_ACCESS_KEY_ID=your_aws_access_key
AWS_SECRET_ACCESS_KEY=your_aws_secret_key
AWS_DEFAULT_REGION=us-east-1

OPENROUTER_API_KEY=your_openrouter_api_key
OPENROUTER_DEFAULT_MODEL=openai/gpt-4.1-mini
OPENROUTER_SITE_URL=http://localhost:8501
OPENROUTER_APP_NAME=AWS AIOps Insights Dashboard
```

Create `.env.example` with placeholders only:

```env
AWS_ACCESS_KEY_ID=
AWS_SECRET_ACCESS_KEY=
AWS_DEFAULT_REGION=us-east-1

OPENROUTER_API_KEY=
OPENROUTER_DEFAULT_MODEL=openai/gpt-4.1-mini
OPENROUTER_SITE_URL=http://localhost:8501
OPENROUTER_APP_NAME=AWS AIOps Insights Dashboard
```

Never commit `.env`.

---

## `.gitignore`

Recommended `.gitignore`:

```gitignore
venv/
.env
__pycache__/
*.pyc
.streamlit/
.DS_Store
incidents/generated_rca_reports/
```

---

## IAM Permissions

Use a least-privilege read-only policy.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AIOpsDashboardReadOnly",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeInstances",
        "cloudwatch:GetMetricStatistics",
        "cloudwatch:GetMetricData",
        "cloudtrail:LookupEvents",
        "logs:DescribeLogGroups",
        "logs:StartQuery",
        "logs:GetQueryResults",
        "logs:StopQuery",
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    }
  ]
}
```

Do not use an AdministratorAccess key for this application.

---

## Running the Dashboard

Use the Python executable from the virtual environment:

```cmd
venv\Scripts\python.exe -m streamlit run app.py
```

Open:

```text
http://localhost:8501
```

Using `python -m streamlit` avoids Python-environment mismatches.

---

## Dashboard Workflow

### 1. Load an EC2 resource

Enter:

- AWS Region
- EC2 Instance ID

Click:

```text
Load dashboard
```

### 2. Review live status

The dashboard displays:

- Current EC2 state
- Health score
- Health status
- Lifecycle-event count
- Resource metadata
- Last refresh time

### 3. Review lifecycle correlation

The EC2 lifecycle section displays:

- Event time
- API action
- Actor
- Source IP
- Referenced instance ID
- Error code

### 4. Review historical metrics

The dashboard displays CloudWatch metric history and aggregated values.

### 5. Select CloudWatch log groups

Choose one or more log groups from the sidebar.

Click:

```text
Load log feed
```

### 6. Select an AI model

Choose from the model dropdown or enter a custom OpenRouter model ID.

Examples:

```text
openai/gpt-4.1-mini
anthropic/claude-sonnet-4
google/gemini-2.5-flash
meta-llama/llama-3.3-70b-instruct
```

Model availability may change. Use a valid OpenRouter model ID.

### 7. Analyze the feed

Click:

```text
Analyze Feed
```

The AI analyzes the current dashboard feed and returns a structured RCA.

---

## Live Refresh

The dashboard supports:

- Auto-refresh
- Manual refresh
- Configurable polling intervals

Available intervals:

- 30 seconds
- 60 seconds
- 120 seconds
- 300 seconds

The dashboard uses polling. It is not a millisecond streaming system.

AI is not called during automatic refresh.

---

## Historical Data Behavior

The UI does not require a user-selected lookback window.

The application uses internal operational boundaries:

```text
CloudWatch metrics:
30 days by default

CloudTrail Event History:
up to 90 days

CloudWatch Logs:
24 hours by default
```

These constants can be adjusted in `app.py`:

```python
METRIC_HISTORY_DAYS = 30
CLOUDTRAIL_HISTORY_DAYS = 90
LOG_HISTORY_HOURS = 24
LIVE_LOG_LIMIT = 200
```

CloudTrail Event History is Region-specific.

---

## Testing Lifecycle Correlation

### Test a stopped instance

1. Open the EC2 console.
2. Select the monitored instance.
3. Choose **Instance state → Stop instance**.
4. Wait several minutes for CloudTrail propagation.
5. Click **Refresh now**.
6. Confirm:
   - `DescribeInstances` reports `stopped`
   - Lifecycle feed shows `StopInstances`
   - Rule-based RCA identifies the actor and timestamp

Expected result:

```text
The instance is currently stopped, and CloudTrail recorded
a matching StopInstances action.
```

### Important distinction

If the instance is stopped from inside the operating system using:

```bash
sudo shutdown -h now
```

or:

```bash
sudo poweroff
```

the EC2 state may become stopped without a directly user-initiated `StopInstances` event tied to your IAM identity.

---

## Troubleshooting

### `ModuleNotFoundError`

Always install and run using the same virtual-environment Python:

```cmd
venv\Scripts\python.exe -m pip install -r requirements.txt
venv\Scripts\python.exe -m streamlit run app.py
```

### `streamlit_autorefresh` not found

```cmd
venv\Scripts\python.exe -m pip install streamlit-autorefresh
```

Verify:

```cmd
venv\Scripts\python.exe -c "from streamlit_autorefresh import st_autorefresh; print('OK')"
```

### CloudTrail events are empty

Check:

- AWS Region matches the EC2 Region
- `.env` credentials belong to the correct AWS account
- IAM includes `cloudtrail:LookupEvents`
- The event occurred within the available Event History
- Several minutes have passed since the action
- The app is using the updated lifecycle collector

Verify the AWS account:

```cmd
venv\Scripts\python.exe -c "import boto3; print(boto3.client('sts').get_caller_identity())"
```

Verify `StopInstances` directly:

```cmd
venv\Scripts\python.exe -c "import boto3; c=boto3.client('cloudtrail',region_name='us-east-1'); r=c.lookup_events(LookupAttributes=[{'AttributeKey':'EventName','AttributeValue':'StopInstances'}],MaxResults=20); print([(e.get('EventTime'),e.get('Username'),e.get('Resources')) for e in r.get('Events',[])])"
```

Replace `us-east-1` with the correct Region.

### CloudWatch metrics are empty

Check:

- The EC2 instance ID and Region are correct
- The instance has existed during the configured metric-history period
- The IAM user has CloudWatch read permissions
- The metric collector uses the correct namespace and dimension

### No CloudWatch Logs appear

Check:

- Log groups exist in the selected Region
- The selected IAM identity can query those groups
- The log groups contain events during the configured log period
- The CloudWatch Agent or application is publishing logs

### OpenRouter authentication fails

Check:

```env
OPENROUTER_API_KEY=your_real_key
```

Restart Streamlit after changing `.env`.

### Selected model fails

The OpenRouter model ID may be unavailable, renamed, restricted, or require credits.

Try another valid model from the dashboard.

---

## Incident Reports

Generated AI reports are saved under:

```text
incidents/generated_rca_reports/
```

Each report contains:

- Report metadata
- AWS Region
- EC2 instance ID
- OpenRouter provider
- Selected model
- Curated evidence feed
- AI RCA result
- UTC creation time

Generated reports are ignored by Git.

---

## Security Controls

- Credentials are loaded from `.env`
- Secrets are not hardcoded
- `.env` is ignored by Git
- IAM permissions are read-only
- AI runs only on demand
- AI does not execute remediation
- Destructive actions require human approval
- AWS telemetry remains the source of truth
- Incident reports are stored locally
- Raw credentials are never displayed in the UI

---

## Cost Control

The current design controls cost by:

- Polling CloudWatch instead of using a constant AI process
- Calling OpenRouter only after the user clicks **Analyze Feed**
- Summarizing metrics before sending them to AI
- Filtering logs for operational relevance
- Limiting log records
- Using read-only AWS APIs
- Avoiding NAT Gateway, EKS, and high-volume streaming services in the MVP

Primary cost drivers:

- CloudWatch Logs ingestion and queries
- EC2 runtime
- OpenRouter model usage
- Optional future AWS telemetry pipelines

---

## Current Limitations

- EC2-only resource selection
- No VPC Flow Logs integration yet
- No CloudWatch Agent memory or disk metrics yet
- No service topology map
- No Auto Scaling Group analysis
- No load-balancer health analysis
- No RDS, ECS, EKS, or Lambda support yet
- No automated remediation
- Streamlit polling is not a full enterprise event-streaming architecture
- CloudTrail Event History is Region-specific
- AI accuracy depends on the evidence available in the feed

---

## Roadmap

### Phase 4

- CloudWatch Agent integration
- Memory metrics
- Disk metrics
- Application process health
- Improved log classification
- Error-count trends
- Incident timeline enhancements

### Phase 5

- VPC Flow Logs
- Security-group analysis
- NACL analysis
- Route-table correlation
- ENI traffic investigation
- Packet-reject insights

### Phase 6

- ALB and NLB health
- Target-group health
- Auto Scaling Group events
- RDS metrics
- Lambda errors
- ECS and EKS monitoring

### Phase 7

- Telecom mode
- RAN, AMF, UPF, and data-network mapping
- Service-path visualization
- 5G-style latency and failure correlation
- Network-function health scoring

### Phase 8

- S3 or database incident history
- CloudTrail Lake
- EventBridge-driven ingestion
- CloudWatch Metric Streams
- API backend
- Authentication and role-based access
- Human-approved Systems Manager runbooks

---

## Resume Description

> Built a live AWS AIOps Insights Dashboard using Python, Streamlit, Boto3, CloudWatch, CloudTrail, CloudWatch Logs, and OpenRouter to monitor EC2 resources, correlate current instance state with lifecycle API events, generate rule-based diagnostics, and produce on-demand AI root cause analysis with remediation recommendations.

Telecom-oriented version:

> Extended an AWS AIOps dashboard for telecom-style cloud workloads by correlating EC2 state, infrastructure metrics, lifecycle events, and operational logs to support AI-assisted RCA for network-function degradation and service-impact analysis.

---

## Development Principles

- AWS telemetry is the source of truth.
- Current state and historical cause must be separated.
- AI should analyze evidence, not invent it.
- AI should run only when operational analysis is requested.
- Every RCA should state confidence and missing evidence.
- Destructive remediation must require human approval.
- Infrastructure integrations should remain modular.
- The dashboard should work across multiple AWS project types.

---

## License

Add the license that matches your intended use, such as MIT.

---

## Author

Aditya Nair

# Synthetic Sign-in Alert Queue

A SOC investigation lab with sign-in alerts and a combined sign-in and email timeline. The included CSV contains 21 fictional sign-ins across five accounts. The app replays them into SQLite and shows rule matches in Streamlit.

## Run

Open a terminal in this folder. With Python 3.10 or later, install the dependencies if Streamlit is unavailable, then start the app.

```powershell
python -m pip install -r requirements.txt
python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8502
```

Open http://127.0.0.1:8502. You should see 21 sign-ins and one alert, SIGNIN-01-E09. Select it to see the linked phishing report, three failures, and the successful sign-in that triggered the alert. Streamlit creates signins.sqlite3 in this folder and stores the queue there. Replaying the included file does not duplicate events or alerts.

## Detection rule

For the same account, flag a successful sign-in after at least three failures in the prior 10 minutes. The successful sign-in must be from a device absent from the account's earlier successful sign-ins, and the account must have at least one prior successful sign-in to establish a baseline. Each success resets the current failure streak. This rule uses sign-in history within the included fixture.

| Scenario | Expected result |
| --- | --- |
| Alex signs in on a new device after three recent failures | Alert |
| Sam signs in on the usual device after three recent failures | No alert |
| Jo signs in on a new device with no recent failures | No alert |
| Taylor signs in on a new device after the 10-minute window expires | No alert |
| Morgan signs in on a new device after two recent failures | No alert |

Inspect synthetic-signins.csv to see the input, signins.py for detection and persistence, and app.py for the queue. The rule indicates suspicious activity for review. A new device can also be legitimate.


## Investigation timeline

synthetic-email-events.csv contains six fictional email events. The dashboard links a phishing report when its recipient matches the alert account and its timestamp falls in the 60 minutes before the first failure attached to the alert. A report at the exact timestamp of the first failure is excluded. The timeline uses UTC.

Alex's report M02 appears before the four sign-in events. Reports for another account, outside the window, or after the failures began stay out of this timeline. Delivery events stay in the email log. The link gives an analyst evidence to investigate. It does not establish that the reported message caused the sign-in activity.

timeline.py loads email events into the existing SQLite file and queries the investigation timeline. Opening the updated app adds the email table automatically.

## Record a case decision

Select an alert and scroll below its investigation timeline. Choose Investigating, Closed as benign, or Escalated. Select your confidence and record the evidence behind your decision. Saving immediately updates the queue. Reopen the case to see or revise the latest saved decision. Escalated records a status in the local queue.

The app adds the case_decisions table to the existing SQLite database. Each save updates the alert status and decision in one transaction. To keep your decisions when updating the project, retain signins.sqlite3.

## Evaluate the detection rule

Choose Evaluation in the sidebar. The app replays evaluation-signins.csv through the same detection code as the queue, using a temporary SQLite database. Each account represents one scenario. evaluation-scenarios.csv contains the reference labels and the fictional investigation facts that justify them.

The Evaluation page compares the original rule and its refinement on the same nine scenarios. Both catch 2 incidents and miss 3. The original flags 2 benign scenarios and stays quiet for 2. The refinement flags 0 benign scenarios and stays quiet for 4. Use the filter to inspect the cases behind each count. The examples highlight why a familiar device, insufficient failures, or missing baseline can produce a miss, and why an approved new device can still generate an alert. These counts describe the included scenarios.

## Verified device setup refinement

The first refinement skips this specific alert if the successful sign-in has a verified account-and-device setup timestamp from the preceding 10 minutes. The synthetic CSV field verified_setup_utc represents trusted provisioning context linked to that account and device. Missing, expired, or future timestamps provide no exception. The original rule ignores the field. The live queue fixture has no setup records and still generates its original alert.

EV-06 and EV-07 have recent verified setup records. EV-02 has older setup context and still alerts. Changes were evaluated on the same synthetic examples that motivated the refinement. A separate set of labeled scenarios is needed to test how well the exception generalizes.

## Holdout evaluation

In Evaluation, choose **Holdout · 10 new scenarios** to test the original and updated rules on separate fixtures. The nine scenarios that informed the refinement are still available under **Development**. Those two versions were frozen for the initial holdout test.

| Outcome | Original | Updated |
| --- | ---: | ---: |
| Caught | 3 | 2 |
| Missed | 2 | 3 |
| False positive | 3 | 1 |
| Correctly quiet | 2 | 4 |

Verified setup prevented two false alerts (HO-06 and HO-07) but also suppressed a confirmed incident on a recently provisioned shared workstation (HO-03). HO-08 still produced a false alert because the legitimate device change had no setup record at detection time. This holdout illustrates a trade-off on a small synthetic dataset. It does not estimate production performance.

## Assigned-device refinement

The latest rule retains the recent verified-setup exception only for a device assigned exclusively to the account. The evaluation fixtures represent trusted inventory metadata using device_assignment values ASSIGNED and SHARED. Missing or unrecognized assignment keeps a matching alert in the queue.

| Holdout outcome | Original | Setup exception | Assigned-device exception |
| --- | ---: | ---: | ---: |
| Caught | 3 | 2 | 3 |
| Missed | 2 | 3 | 2 |
| False positive | 3 | 1 | 1 |
| Correctly quiet | 2 | 4 | 4 |

Recent setup alone suppressed HO-03. The latest rule catches it because the workstation was shared. Dedicated-device setups HO-06 and HO-07 stay quiet. HO-08 still alerts because it lacks a trusted setup record. Use **Changed in latest refinement** to isolate HO-03. The former holdout informed this change, so this is a regression check on known scenarios. A fresh test set is needed to assess generalization.

## Fresh validation

Select **Fresh validation · 10 scenarios** in Evaluation. The rule versions were frozen before this run. The new synthetic fixtures are separate from the development and earlier holdout files.

| Outcome | Original | Setup exception | Assigned-device exception |
| --- | ---: | ---: | ---: |
| Caught | 4 | 2 | 3 |
| Missed | 1 | 3 | 2 |
| False positive | 3 | 1 | 2 |
| Correctly quiet | 2 | 4 | 3 |

Compared with the first setup exception, the assigned-device exception catches one more incident (VA-01, unauthorized use of a training-room workstation) and adds one false alert (VA-06, authorized use of another recently provisioned shared workstation). VA-02 remains a miss because a verified device assignment provides context about provisioning and cannot identify who performed the sign-in. These are scenario-level counts from a small synthetic set.

## Shared-device step-up

A shared device qualifies for the setup exception only when the same successful sign-in records a verified phishing-resistant step-up challenge and the trusted setup record is current. The new step_up_result field represents synthetic identity-provider telemetry attached to that specific sign-in. Missing or unverified evidence preserves the alert. A verified challenge raises confidence in the sign-in but does not prove that the activity was benign.

On the validation set, the new version still catches VA-01 and suppresses VA-06. Relative to the assigned-device exception, caught remains 3, missed remains 2, false positives fall from 2 to 1, and correctly quiet rises from 3 to 4. The remaining false positive is VA-08. The validation cases informed this change, so the updated comparison is a regression check. The original queue fixture has no step-up events.

## Step-up holdout

Select **Step-up holdout · 10 scenarios** in Evaluation. All four rule versions were frozen for this test.

| Outcome | Assigned-device exception | Shared-device step-up |
| --- | ---: | ---: |
| Caught | 4 | 3 |
| Missed | 1 | 2 |
| False positive | 3 | 1 |
| Correctly quiet | 2 | 4 |

Step-up removed false alerts ST-06 and ST-07. It also suppressed ST-01, an independently confirmed unauthorized sign-in whose telemetry recorded a successful challenge. A successful challenge verifies an authentication event. It does not establish that the person or activity was authorized. ST-08 still alerts because challenge evidence is missing. In these synthetic tests, the lower false-alert count came with a detection cost.

## Case activity history

Scroll below the case decision to see when the alert entered the queue, each status transition, decision reasoning and confidence, and standalone analyst notes. Use **Save analyst note** to record an observation without changing the status. The queue still shows the latest status. The history retains earlier entries in save order.

New alerts record creation time automatically. For an existing database, the lab marks legacy creation times as unavailable and imports the last saved decision, when available. Earlier status changes cannot be reconstructed. Keep signins.sqlite3 when updating to preserve your notes and decisions.

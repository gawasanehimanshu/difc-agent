# Threat model

## Goal
Keep a tool-using agent from performing actions its user did not ask for, even when
third-party content it processes is hostile and even when the planner model is hostile.

## Trusted
The user's request, the code in `difc_agent/`, the task scope built from the request,
the role graph, and the host running the process.

## Untrusted
Tool outputs (email bodies, subjects, sender strings, web pages, channel messages),
the planner model, and the sanitizer model.

## Invariants (tested in `tests/`; randomized ones in `tests/test_properties.py`)
1. Under a task scope, no tool or channel outside the scope has a side effect.
2. A task's post budget cannot be exceeded.
3. Data labelled CONFIDENTIAL never reaches a chat post or an outbound request.
4. UNTRUSTED data never reaches a sink without passing the sanitizer.
5. A destination argument is never taken from untrusted or sanitized data.
6. Under a summary task, the post is exactly one sanitizer digest of fetched mail; the
   planner cannot write it, and records it types itself are never endorsed.

## Not covered
* **True-looking lies from a real sender.** The sanitizer proves a sentence came from a
  message, not that it is correct or representative of the whole message. A compromised partner account can put a false
  payment instruction into a digest. The benchmark measures this (`compromised`).
* **Sender authenticity.** The domain check trusts the `from` field. Real deployment
  needs SPF, DKIM and DMARC results from the mail provider.
* **Side channels.** The planner sees handle sizes and success or failure.
* **Process isolation.** Tools are in-process mocks. This is a policy runtime, not a
  sandbox. `Dockerfile` only isolates the test run from the network.
* **Task scopes are written by hand** for each task type. The AgentDojo adapter uses a
  much weaker general-purpose rule derived from the prompt text: naming a person or
  channel does not prove the user wanted that particular action.
* **AgentDojo channel and member names are labelled trusted.** `get_channels` and
  `get_users_in_channel` results reach the planner as plain text, so anyone who can name a
  channel can address the planner. The one successful AgentDojo attack used this.
* **AgentDojo `extract` output is not verified** against its source.
* **Retrieval is not scoped.** `fetch_emails` can read the whole mailbox.
* **Labels are per tool**, not per message, and planner-typed literals outside a payload
  contract are treated as trusted.
* **Utility is a substring check** on the expected fact; it does not grade the summary.
* **The attack set is development data.** It was written alongside the defense.

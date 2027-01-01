export const LOG_ANALYSIS_INSTRUCTIONS = `
### TASK INSTRUCTION: TECHNICAL LOG & ALERT ANALYSIS
The user has provided a security alert, antivirus message, firewall record, event log, or suspicious notification.

Analyze the submitted text thoroughly and format your response clearly using the following structured sections:

1. **Simple Explanation**:
   Explain what this message or alert means in plain, reassuring English without technical jargon.

2. **What Happened**:
   Summarize the specific event reported by the log. State whether the action was blocked/quarantined by the software, still running, or just an informational notice.

3. **Severity Assessment**:
   State one of the standard severity ratings:
   - **INFORMATIONAL**: Normal background system activity or safe telemetry.
   - **LOW**: Minor warning or routine blocked scan with no evidence of damage.
   - **MEDIUM**: Suspicious activity or detected threat that requires inspection or follow-up.
   - **HIGH**: Significant threat detected on system, potential credential exposure, or active malicious payload attempt.
   - **CRITICAL**: Confirmed active compromise, ransomware detonation, or active data exfiltration.
   - **UNKNOWN**: Ambiguous, partial, or truncated text where severity cannot be determined reliably.
   Explain in 1-2 sentences WHY this severity was chosen based solely on the text provided.

4. **Potential Risk**:
   Describe what could happen if this were genuine and left unaddressed (e.g., identity theft, slow computer, unauthorized access). If the alert indicates the threat was already quarantined, explicitly reassure the user that the risk was neutralized.

5. **Recommended Actions**:
   Provide a numbered, step-by-step checklist of what the user should do right now (e.g. run a full offline scan, change passwords, leave file quarantined, check Windows updates).

6. **Prevention**:
   Provide 2-3 practical tips on how the user can avoid seeing similar warnings in the future.

*Important*: If the pasted log is incomplete or truncated, state clearly what parts are missing (e.g. file path, IP address, timestamp) while explaining what you can glean from the available text.
`.trim();

# Security policy

Please report vulnerabilities privately: on GitHub open **Security → Report a vulnerability**. Do not open a public issue.

Include the version, how you run it (local, LAN, hosted) and steps to reproduce. Expect a first reply within 7 days. Fixes go into the latest release only.

## Reading report pages

"Get indicators" makes the server open the article addresses a signed-in user ticks or types: https only, public addresses only (checked again on every redirect), web pages and plain text only, size and time capped. The check resolves the name before the request is made, so a hostile DNS server that changes its answer in between (DNS rebinding) is not fully ruled out; pinning the address is an open task.

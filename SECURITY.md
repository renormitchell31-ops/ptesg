# Security Policy

## Reporting a vulnerability

Please report security issues **privately** through GitHub security advisories: open the repository's **Security** tab
and choose **Report a vulnerability**. Please do not open a public issue or pull request for a vulnerability.

Helpful details: affected command or file, steps to reproduce, and the impact you expect. Do not include real private
keys, seed phrases or other people's data.

This is a volunteer project. There is no bug bounty and no guaranteed response time, but reports are read and taken
seriously.

## What PTESG does and does not do

- It **never fetches, opens or resolves** the links it scans. URL, message and prompt scans are static text analysis.
- It **never executes trades**. The trade gate is a dry run and ends in BLOCKED or READY_FOR_HUMAN_REVIEW.
- It holds **no wallets or private keys** and never signs, approves or sends transactions.
- A PASS is **not proof of safety**. PTESG is a heuristic aid, not an audit.

## In scope

Bypasses of a documented check, crashes or hangs on hostile input, anything that would make the tool fetch a scanned
link or leak local data, and weaknesses in Risk Card signing or verification.

## Out of scope

Scams or links that PTESG does not claim to detect, and issues in third-party services.

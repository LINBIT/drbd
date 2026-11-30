```toml
impact = []
sequence = "unknown"
reproducer = "none"
cases = []
nodes = {diskful = 0, diskless = 0}
```

<!--
For a feature, cleanup or other issue that is not a bug, choose "Non-bug"
from the template menu instead.

The triage block above stays the first content of the description. Until
impact and nodes are set, drbd-triage lists the bug as untriaged.
Fields and rules: https://gitlab.at.linbit.com/drbd/drbd-triage/-/blob/main/README.md#bugs
Values: https://gitlab.at.linbit.com/drbd/drbd-triage/-/blob/main/vocabulary.toml
Process: https://gitlab.at.linbit.com/linbit/ai-assistants/-/tree/main/drbd/skills/drbd-gitlab-process
-->

## Symptom

<!--
What a user sees, as text: the first wrong kernel log line, drbdsetup status
or events2 per node, the end state. The DRBD version as git describe. If the
bug is silent, how to detect it.
-->

## Sequence

<!-- Topology, relevant options, and the steps that lead to the bug. -->

## Cause

<!-- Functions and the introducing commit; mark what is inferred. Fix directions. -->

## Reproducer

<!--
An msim scenario or a drbd9-test as a fenced block, with the commit of the
test repository it was written for; or the manual steps.
Alternatively: A link to a branch or merge request if it requires changes to
the test infrastructure.
-->

## Workaround

<!-- What clears the state or avoids the bug, or "none known". -->

/label ~Bug

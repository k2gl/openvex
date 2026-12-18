# Consuming vulnerability impact statements

Match each statement to the actual vulnerability and the exact product version
or artifact identifier in your inventory. `Document::statementsFor()` returns
matching product and subcomponent statements to inspect.

Before acting on an impact assessment, establish that the document came from an
authorized source. The OpenVEX model validates the document's structure and the
relationships between status, justification and impact or action statements. A
canonical document ID provides a stable identifier for the statements.

Treat `under_investigation` as awaiting a decision. For `affected`, retain the
recommended action. For `fixed`, check that the installed product is the fixed
version. For `not_affected`, record the justification or impact statement in the
audit trail and apply your vulnerability management policy.

When an updated assessment arrives, retain the document identity and timestamps
so the decision can be traced to the corresponding statement. See the
[README](../README.md#read-and-query-a-document) for querying statements.

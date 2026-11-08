# Rule comparison fixtures

17 synthetic scenarios authored before the comparison, not real incident recordings. SAMPLE/ADMIN_SAMPLE are inert placeholders; no command is executed. Ground truth is the scenario's **investigation policy**, including authorization, not merely the presence of encoding. The engine only reads source, EventID, Image and CommandLine and cannot determine authorization.

C01–C04: unauthorized encoded host startup. C05–C06: explicitly authorized encoded automation (negative under this policy, although behavior-positive). C07–C09/C13: other executable names. C10–C12/C15–C16: ordinary command/script arguments containing marker text. C14: ordinary startup. C17: positive scenario with CommandLine withheld; excluded from scoring under both rules.

Expected comparison: -enc recovers C02–C04; basename/body boundaries remove C07/C08/C10/C11/C16 alerts; authorized C06 becomes a new FP while C05 remains an FP. These fixtures expose tradeoffs; they do not estimate real-world prevalence or production precision. Original lesson samples retain their original labels and are evaluated separately.

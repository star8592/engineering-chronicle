# Agent entrypoint — engineering-chronicle

## Cross-project SSH/login preflight

Before SSH, DevControl/Zoria/Next, browser, OAuth, payment, production deployment or credentials, read the [one EngineeringOS access/authentication lessons runbook](https://github.com/star8592/EngineeringOS/blob/main/docs/operations/CROSS_PROJECT_ACCESS_AND_AUTH_LESSONS.md). Start from this project's last successful authorized host alias and tool scope; SSH connection does not prove command authorization. Do not guess an IP, override SSH safety or treat mock evidence as production. Local AGENTS.md rules remain binding.

## Mandatory research-first engineering workflow

For architecture, performance, reliability and feature implementation, follow the [EngineeringOS canonical seven-step research-first workflow](https://github.com/star8592/EngineeringOS/blob/main/docs/operations/RESEARCH_FIRST_ENGINEERING_WORKFLOW.md): localize the actual problem → search primary sources and upstream implementations → compare maturity, performance, license and maintenance → run a minimal reproducible experiment → reuse/adapt/integrate → release with targeted verification and automatic rollback → share verified findings. Every chronicle entry must distinguish observed facts, source claims, hypotheses, reproduced results and decisions. Preserve original source links, exact revisions, test outputs, limitations and applicability; never convert an unverified proposal into a project-wide fact.

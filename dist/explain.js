export const EXPLAIN_TOPICS = ["incident", "rules", "verdicts"];
export function explain(topic) {
    if (topic === "incident") {
        return [
            "Why signreach exists: the HashiCorp CI incident (checked 2026-12-09)",
            "",
            "Vendor statement (bulletin HCSEC-2026-64, published 2026-12-07,",
            "updated 2026-12-08, discuss.hashicorp.com): HashiCorp identified",
            "malicious activity in its CI systems on 2026-12-05 and investigated",
            "whether build, signing and distribution credentials were accessed.",
            "As of the 2026-12-08 update it had not identified evidence that",
            "published community or enterprise releases were compromised; its",
            "investigation into the Signore1 signing key was complete with no",
            "evidence the key was compromised or exfiltrated; a review of",
            "release-signing activity from 2026-12-04 to 2026-12-08 found no",
            "unauthorized successful release-signing. The overall investigation",
            "was still ongoing, new releases were restricted, and users were",
            "told to pin dependencies, use lock files and pause auto-upgrades.",
            "",
            "Researcher claim (Aikido, reported 2026-12-07; not a HashiCorp",
            "statement): two bot accounts pushed branches carrying secret-",
            "stealing workflows/tests into 12 hashicorp repositories on",
            "2026-12-05, and credentials left the CI environment of at least",
            "six repositories (Vault, Packer, dev-portal, and the AWS, Google",
            "and Azure Terraform providers), apparently including release keys",
            "and signing-service credentials. Aikido also reported no malicious",
            "code on default or release branches or in published releases.",
            "",
            "Those two accounts differ, and signreach does not settle them.",
            "The lesson that does not depend on the outcome: a signed release",
            "only helps if the signing path is clean. signreach maps that path",
            "in your own repository - which triggers can reach which secret",
            "names, through which jobs, next to which unpinned third-party",
            "actions and signing steps.",
        ].join("\n");
    }
    if (topic === "rules") {
        return [
            "signreach rules",
            "",
            "SR001 critical  untrusted trigger + checkout of PR code (head/merge",
            "                ref, actions/checkout or shell in run:)",
            "SR002 critical  untrusted trigger + secrets referenced in the job",
            "SR003 high      excess write permissions next to secrets/signing",
            "SR004 high      third-party action not pinned to a full SHA next",
            "                to secrets/signing",
            "SR005 critical  signing step sharing a job with an unpinned action",
            "                or a curl-pipe-to-shell step",
            "SR006 medium    no permissions block (repository default applies)",
            "SR007 high      secrets: inherit on a reusable workflow call",
            "SR008 high      curl/wget piped to a shell next to secrets",
            "",
            "Untrusted triggers: pull_request_target, workflow_run,",
            "issue_comment, issues, discussion, discussion_comment,",
            "pull_request_review, pull_request_review_comment.",
            "Secret values are never read or printed - names only.",
            "",
            "Shell checkout detection (SR001) is pattern matching over an",
            "enumerated list of bash constructs (case branches, function",
            "bodies, coproc, loops, wrappers, nested shells and more - see",
            "the README honest limits for the full list). It is not a full",
            "bash parser: constructs outside the list can evade it, so",
            "SAFE means no listed pattern was found, not proof of safety.",
        ].join("\n");
    }
    if (topic === "verdicts") {
        return [
            "signreach verdicts and exit codes",
            "",
            "EXPOSED  a critical path exists (exit 1)",
            "AT-RISK  high/medium findings, no critical path (exit 1, or 0",
            "         with --fail-on exposed)",
            "SAFE     workflows parsed, no findings (exit 0)",
            "UNKNOWN  no workflow found or none could be parsed (exit 2)",
            "",
            "UNKNOWN is fail-closed: an unparseable workflow is never SAFE.",
        ].join("\n");
    }
    return null;
}

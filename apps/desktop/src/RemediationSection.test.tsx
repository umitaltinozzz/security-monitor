import { describe, expect, it } from "vitest";
import { readCopy, safeError } from "./utils";

describe("remediation error messages", () => {
  it.each([
    "remediation_agent_project_config",
    "remediation_repo_dirty",
    "remediation_timed_out",
    "agent_cli_unavailable",
    "ai_provider_not_allowed",
    "remediation_image_invalid",
    "remediation_shell_not_allowed",
    "sandbox_unavailable",
  ])("maps %s to its own localized message", (code) => {
    for (const language of ["en", "tr"] as const) {
      const t = (key: string) => readCopy(language, key);
      expect(safeError(code, t)).toBe(t(`error.${code}`));
      expect(safeError(code, t)).not.toBe(t("error.unknown"));
    }
  });

  it("uses the safe fallback for obsolete or unknown codes", () => {
    const t = (key: string) => readCopy("en", key);
    expect(safeError("remediation_opencode_project_config", t)).toBe(t("error.unknown"));
  });
});

import { fireEvent, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { findingFixture, renderWithWorkspace, workspaceData } from "../test-fixtures";
import { Review } from "./Review";

describe("Review Ask context", () => {
  it("passes the finding's project ID separately from its advisory label", () => {
    const setContext = vi.fn();
    const finding = findingFixture("finding-1", "critical");
    finding.advisory_id = "CVE-2026-1234";
    renderWithWorkspace(
      <Review />,
      workspaceData({
        findings: [finding],
        instances: [
          {
            id: finding.component_instance_id,
            component_id: "component-1",
            project_id: "project-1",
            asset_id: null,
            service_id: null,
            deployment_id: null,
            evidence: [],
            created_at: "2026-01-01T00:00:00Z",
            last_seen_at: null,
          },
        ],
      }),
      { setContext },
    );

    fireEvent.click(screen.getByRole("button", { name: "actions.ask" }));
    expect(setContext).toHaveBeenCalledWith({ label: "CVE-2026-1234", projectId: "project-1" });
  });
});

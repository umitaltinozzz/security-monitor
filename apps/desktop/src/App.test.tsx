import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const apiMocks = vi.hoisted(() => ({ loadWorkspace: vi.fn() }));

vi.mock("./api", () => ({
  api: {
    saveSettings: vi.fn(async () => undefined),
    aiConfiguration: vi.fn(async () => {
      throw "storage_unavailable";
    }),
  },
  loadWorkspace: apiMocks.loadWorkspace,
  workspaceSections: [
    "settings",
    "projects",
    "assets",
    "links",
    "findings",
    "scannerFindings",
    "advisories",
    "newsSignals",
    "components",
    "instances",
    "evidence",
    "runs",
    "audit",
  ],
}));

import { App } from "./App";

describe("Security Monitor first-run experience", () => {
  beforeEach(() => {
    apiMocks.loadWorkspace.mockResolvedValue({
      settings: {
        language: "en",
        theme: "system",
        onboarding_completed: false,
        public_downloads_enabled: false,
        scan_interval_hours: 24,
        ecosystems: ["npm", "pypi", "cargo"],
      },
      projects: [],
      assets: [],
      findings: [],
      scannerFindings: [],
      advisories: [],
      newsSignals: [],
      components: [],
      instances: [],
      evidence: [],
      runs: [],
      audit: [],
    });
  });

  it("explains the local-first privacy defaults before setup choices", async () => {
    render(<App />);

    await waitFor(() => {
      expect(
        screen.getByRole("heading", { name: "Your data stays local by default" }),
      ).toBeVisible();
    });
    expect(
      screen.getByText(/Project paths, source code, lockfiles, and inventory stay on this device/),
    ).toBeVisible();
    expect(screen.getByRole("button", { name: "Skip for now" })).toBeEnabled();
  });

  it("shows product-matched feed items in a separate unverified news row", async () => {
    apiMocks.loadWorkspace.mockResolvedValue({
      settings: {
        language: "en",
        theme: "system",
        onboarding_completed: true,
        public_downloads_enabled: false,
        scan_interval_hours: 24,
        ecosystems: ["npm", "pypi", "cargo"],
      },
      projects: [],
      assets: [],
      findings: [],
      scannerFindings: [],
      advisories: [],
      newsSignals: [
        {
          id: "news-fixture",
          feed_id: "fixture-feed",
          external_id: "nextjs-1",
          title: "Next.js security update",
          summary: "A middleware issue affects Next.js deployments.",
          url: "https://security.example.test/nextjs/one",
          published_at: "2026-10-24T12:00:00Z",
          first_seen_at: "2026-10-24T12:00:00Z",
          last_seen_at: "2026-10-24T12:00:00Z",
          matched_projects: ["project-local"],
          matched_products: ["next"],
          advisory_id: null,
          archived_at: null,
        },
      ],
      components: [],
      instances: [],
      evidence: [],
      runs: [],
      audit: [],
    });

    render(<App />);

    expect(await screen.findByText("Unverified news")).toBeVisible();
    expect(screen.getByText("Next.js security update")).toBeVisible();
    expect(screen.getByText("A middleware issue affects Next.js deployments.")).toBeVisible();
  });

  it("keeps updater checks disabled until the user enables public downloads", async () => {
    apiMocks.loadWorkspace.mockResolvedValue({
      settings: {
        language: "en",
        theme: "system",
        onboarding_completed: true,
        public_downloads_enabled: false,
        scan_interval_hours: 24,
        ecosystems: ["npm", "pypi", "cargo"],
      },
      projects: [],
      assets: [],
      findings: [],
      scannerFindings: [],
      advisories: [],
      newsSignals: [],
      components: [],
      instances: [],
      evidence: [],
      runs: [],
      audit: [],
    });

    render(<App />);

    (await screen.findByRole("button", { name: /^Settings$/ })).click();
    expect(await screen.findByRole("button", { name: "Check for updates" })).toBeDisabled();
    expect(screen.getByText(/Update checks are manual/)).toBeVisible();
  });

  it("enables the composer for a finding's project when Ask is clicked", async () => {
    apiMocks.loadWorkspace.mockResolvedValue({
      settings: {
        language: "en",
        theme: "system",
        onboarding_completed: true,
        public_downloads_enabled: false,
        scan_interval_hours: 24,
        ecosystems: ["npm"],
      },
      projects: [
        {
          id: "project-1",
          name: "Example",
          root_path: "C:/example",
          git_remote: null,
          reference_branch: null,
          allowed_ai_providers: [],
          last_scan_at: null,
          created_at: "2026-01-01T00:00:00Z",
          updated_at: "2026-01-01T00:00:00Z",
        },
      ],
      assets: [],
      links: [],
      findings: [
        {
          id: "finding-1",
          advisory_id: "CVE-2026-1234",
          component_instance_id: "instance-1",
          status: "new",
          severity: "critical",
          priority_score: 95,
          priority_reasons: [],
          fingerprint: "fixture",
          repo_status: "unknown",
          production_status: "unknown",
          disposition: null,
          risk_expires_at: null,
          fix_version: null,
          created_at: "2026-01-01T00:00:00Z",
          updated_at: "2026-01-01T00:00:00Z",
        },
      ],
      scannerFindings: [],
      advisories: [],
      newsSignals: [],
      components: [],
      instances: [
        {
          id: "instance-1",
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
      evidence: [],
      runs: [],
      audit: [],
    });

    const { container } = render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Ask" }));
    expect(container.querySelector("#question-composer")).toBeEnabled();
  });
});

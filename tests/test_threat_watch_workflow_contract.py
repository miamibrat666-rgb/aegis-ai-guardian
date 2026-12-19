from pathlib import Path


def test_archive_workflow_uses_runner_summary_and_archives_before_switching_to_main():
    workflow = (
        Path(__file__).parents[1]
        / ".github"
        / "workflows"
        / "public-threat-watch.yml"
    ).read_text(encoding="utf-8")

    assert "GITHUB_STEP_SUMMARY: ${{ github.step_summary }}" not in workflow
    assert "python3 scripts/archive_threat_watch.py" in workflow
    assert "GITHUB_STEP_SUMMARY" in workflow

    archive_step = workflow.index("python3 scripts/archive_threat_watch.py")
    main_checkout = workflow.index("git checkout -B main origin/main")
    assert archive_step < main_checkout

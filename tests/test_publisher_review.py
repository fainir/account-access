"""Check publisher decisions without ever invoking codesign or granting approval."""

from types import SimpleNamespace

import pytest

from scripts import build_signin_update_image as publisher


@pytest.mark.parametrize('status, output, expected', [
    (0, b'APPROVED_ACCOUNT_ACCESS_132\n', True),
    (2, b'', False),
    (2, b'APPROVED_ACCOUNT_ACCESS_132\n', False),
    (0, b'', None),
    (0, b'APPROVED_ACCOUNT_ACCESS_131\n', None),
    (0, b'APPROVED_ACCOUNT_ACCESS_132\nother\n', None),
    (1, b'APPROVED_ACCOUNT_ACCESS_132\n', None),
    (-15, b'', None),
])
def test_only_exact_build_and_affirmative_action_are_accepted(monkeypatch, status, output, expected):
    git_checks = []
    monkeypatch.setattr(publisher, 'command', lambda args, **opts: git_checks.append(args))

    def dialog(argv, **opts):
        assert argv == ['/usr/bin/xcrun', 'swift', str(publisher.ROOT / 'scripts/PublisherReview.swift')]
        assert opts['stdin'] == publisher.subprocess.DEVNULL
        assert set(opts['env']) == {'PATH', 'HOME', 'LANG'}
        return SimpleNamespace(returncode=status, stdout=output)

    monkeypatch.setattr(publisher.subprocess, 'run', dialog)
    if expected is None:
        with pytest.raises(ValueError, match='publisher_review_failed'):
            publisher.review_window()
    else:
        assert publisher.review_window() is expected
    assert git_checks == [['git', 'ls-files', '--error-unmatch', '--',
                           publisher.Path('scripts/PublisherReview.swift')]]


def test_dialog_does_not_turn_on_signing(monkeypatch):
    monkeypatch.setattr(publisher.sys, 'argv', ['builder', '--review-window'])
    monkeypatch.setattr(publisher, 'review_window', lambda: pytest.fail('unexpected prompt'))
    with pytest.raises(SystemExit) as result:
        publisher.main()
    assert result.value.code == 2


def test_native_review_cannot_replace_the_terminal_guard(monkeypatch):
    monkeypatch.setattr(publisher.sys, 'argv', ['builder', '--sign', '--review-window'])
    monkeypatch.setattr(publisher.sys, 'platform', 'darwin')
    monkeypatch.setattr(publisher.os, 'getuid', lambda: 501)
    monkeypatch.setattr(publisher.os, 'geteuid', lambda: 501)
    monkeypatch.setattr(publisher.sys, 'stdin', SimpleNamespace(isatty=lambda: False))
    monkeypatch.setattr(publisher, 'review_window', lambda: pytest.fail('unexpected prompt'))
    with pytest.raises(ValueError, match='publisher_terminal_required'):
        publisher.main()

"""The background service must answer on a busy Mac. The priority code runs here exactly as launchd starts it."""

from pathlib import Path
import re
import shutil
import subprocess
import sys

import pytest

SOURCE = Path(__file__).resolve().parents[1] / "macos/SystemBroker.swift"
LAUNCHER = """
import Foundation
import Darwin
%s
@_silgen_name("posix_spawnattr_setprocesstype_np")
func setProcessType(_ attributes: UnsafeMutablePointer<posix_spawnattr_t?>, _ type: Int32) -> Int32
func start(_ step: String, background: Bool) -> Int32 {
    var attributes: posix_spawnattr_t?
    posix_spawnattr_init(&attributes)
    if background { precondition(setProcessType(&attributes, 0x500) == 0) }
    var words = [strdup(CommandLine.arguments[0]), strdup(step), nil]
    var child = pid_t(), status = Int32()
    precondition(posix_spawn(&child, CommandLine.arguments[0], nil, &attributes, &words, environ) == 0)
    waitpid(child, &status, 0)
    return status
}
func report(_ step: String) {
    let ps = Process()
    ps.executableURL = URL(fileURLWithPath: "/bin/ps")
    ps.arguments = ["-o", "pri=", "-p", String(getpid())]
    let output = Pipe()
    ps.standardOutput = output
    try! ps.run()
    ps.waitUntilExit()
    let priority = String(data: output.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)!
    print(step, getpid(), priority.trimmingCharacters(in: .whitespacesAndNewlines))
    fflush(stdout)
}
switch CommandLine.arguments.last! {
case "service":
    report("service")
    BrokerPriority.raise()
    report("serving")
    exit(start("worker", background: false))
case "worker": report("worker")
default: exit(start("service", background: true))
}
"""


@pytest.mark.skipif(sys.platform != "darwin" or not shutil.which("swiftc"), reason="needs macOS and its Swift compiler")
def test_the_service_and_its_worker_leave_the_lowest_priority_in_the_same_process(tmp_path):
    code = re.search(r"^enum BrokerPriority \{.*?^\}", SOURCE.read_text(), re.M | re.S).group()
    (tmp_path / "main.swift").write_text(LAUNCHER % code)
    program = tmp_path / "priority"
    subprocess.run(["swiftc", "-o", program, tmp_path / "main.swift"], check=True, capture_output=True, timeout=100)
    lines = [line.split() for line in subprocess.run([program], check=True, capture_output=True, text=True,
                                                     timeout=30).stdout.splitlines()]
    # Started once at the lowest priority, then once more as the same process.
    assert [line[0] for line in lines] == ["service", "service", "serving", "worker"]
    (_, first, low), (_, again, raised), (_, serving, kept), (_, _, worker) = lines
    assert first == again == serving
    assert int(low) <= 4 < 20 <= min(int(raised), int(kept), int(worker))


def test_the_service_raises_its_priority_before_it_opens_anything():
    main = SOURCE.read_text().split("static func main() {", 1)[1]
    assert main.index("requireDaemon()") < main.index("BrokerPriority.raise()") < main.index("phase = .arguments")

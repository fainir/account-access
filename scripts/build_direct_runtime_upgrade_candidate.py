"""Build an exact-predecessor signed and notarized Mac updater.

This builder reads a qualified public image and manifest, compiles the fixed
root helper, and produces a reviewable installer. It never runs Installer or
writes to an installed Account Access path.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PLAN_SHA256 = "7949dee76094337190bd9efa31b7e09fc478bf62a3bbdfd44824cc9ba3f3d58b"
BEFORE_SHA256 = "568c79ca3b45ffc357bc5af2b420d481e729630b0120dc6d0058c1a396ad21b1"
AFTER_SHA256 = "6ab5f90fa72dfed84c295d5df4741d3cb9aaf6a0fa89ed155b4cb76400570874"
TARGET_SOURCE = "beda6324d836458a35045ee0d2acd579238d6929"
TARGET_IMAGE_BUILDER_COMMIT = "beda6324d836458a35045ee0d2acd579238d6929"
BASE_IMAGE_SHA256 = "630e77605faac2dfdace9faaa5da55e671335c6b18e62114d7f0224a8574f24c"
COMPONENT_ID = "com.fainir.accountaccess.directruntimeupgrade120recovery"
HELPER_ID = "com.fainir.accountaccess.componentupdate"
TEAM = "WBULD6N4NQ"
APPLICATION_IDENTITY = "E42D109853911EC536C2A07B769D4FC5B7B96BB9"
INSTALLER_IDENTITY = f"Developer ID Installer: Nir Feinstein ({TEAM})"
NOTARY_PROFILE = "AccountAccessPublisher"
SUPPORT_RELATIVE = "Library/Application Support/Account Access"
SUPPORT_RELATIVE_ROOT = "/" + SUPPORT_RELATIVE
RESOURCE_NAMES = {"RuntimeUpgradePlan.json", "BaseManifest.json", "TargetManifest.json", "BaseIdentity.json",
    "TargetIdentity.json", "TargetImage", "AccountAccess-runtimeupgrade", "postinstall"}


@dataclass(frozen=True)
class Release:
    number: str
    plan: str
    before: str
    after: str
    target_source: str
    image_builder: str
    image_base: str
    base_identity: str
    component_id: str
    package_stem: str
    predecessor_build: int | None = None


RELEASE120 = Release('120', PLAN_SHA256, BEFORE_SHA256, AFTER_SHA256, TARGET_SOURCE,
    TARGET_IMAGE_BUILDER_COMMIT, BASE_IMAGE_SHA256,
    '3462087a742f96baab0dbcc5e66e84c1aa408e828f216024529a5d05e7eb7248',
    COMPONENT_ID, 'Account-Access-Direct-Upgrade-120-root-recovery')
RELEASE121 = Release('121', 'e6498358b62136b0b608e83f500566e545df0f48e6b4e9c12994254b46afad67',
    AFTER_SHA256, '0eb9a5bfab615f23f9d3d6e98f7895f7bf46e6196ef8a1e5e07115906f4d443c',
    '08d8f444c65a3a3e26aa94f7ecec5e3372582973', '0f891039d12a06bde718662b4d7ef5feb1fa6b87', AFTER_SHA256,
    'a2516e260e7970d198626d77b849c578a98a232f4a2f6114e7ae0d6050cda4d2',
    'com.fainir.accountaccess.runtimejit121', 'Account-Access-Runtime-121-JIT-fix')
RELEASE122 = Release('122', '233c1ef31180ef7b5b738820dd8d034eea2b9202d8b749eaa752e694d9e156cc',
    RELEASE121.after, 'b6537a7617db5a53540adca82023fdbf50ef45e9ca9e9dd1ae46dd682639832d',
    '26b30499a2da40d66e239563a03289f8066c694e', '8ffabeac02b66ea22d80c40e40b43c4a16298442', RELEASE121.after,
    'c66e4f0f914f5a7c91f4b8e9883f122a0374177717232983c94b58f293d43b1d',
    'com.fainir.accountaccess.ownerconnection122', 'Account-Access-Owner-Connection-122')
RELEASE123 = Release('123', '3c8ce477abff55e5ace62d19a99ee28672e53ae25af6733a1b615f0de6015218',
    RELEASE122.after, '5f3390496afaa436c64e3629cc125cbb4017e9deec8f70e4f5eb06c16e790930',
    'd16c4263cf4b1e9f4dda2bd9bf9ca7e429f75265', 'd16c4263cf4b1e9f4dda2bd9bf9ca7e429f75265', RELEASE122.after,
    '87f18286f03c1cd43891620a8f83fd2a9971c2c2631ed0ddf6cc706fd5768719',
    'com.fainir.accountaccess.betterloop123', 'Account-Access-Betterloop-123')
RELEASE124 = Release('124', '01d9a9a601875f45f7be80c94004f6c41b3fbe4fb44ba62af46fb3c758b916ac',
    RELEASE123.after, '37cadaf59502657983f6cdb4a3bec0a755eb5e0dd041b625151ee51608ab2d8f',
    '276207e2b6f098db0ce860cf6c664d2f6657f4ce', '276207e2b6f098db0ce860cf6c664d2f6657f4ce', RELEASE123.after,
    'f29221487f1b3a2466dbd17d463e1bc6bd3cc3ba67dcc3aca44145106248247d',
    'com.fainir.accountaccess.lemonsqueezy124', 'Account-Access-Lemon-Squeezy-124')
RELEASE125 = Release('125', '5243ef5b66ce6f96f7acac06a6c20d0365ec1281c39157438ad873c77568222c',
    RELEASE124.after, '8abffd8078832752aa13c59e58834b0a9b669656758dab47d4418ae663c41bcd',
    'e0d65ce1803295d96dde96e465bd7e3ace18f32d', 'b8aa5efb57ed39a4806db343adf4e1bf369cf10a', RELEASE124.after,
    'ba147d63f0ece3b237952834eb135b718d457df03eca596ca5e5202bd270e4da',
    'com.fainir.accountaccess.workerstartup125', 'Account-Access-Worker-Startup-125')
RELEASE126 = Release('126', 'f8cdd9ac1cb10d1eec0eaa89ded8ba295a82c946d4dd706c28c30234704db676',
    RELEASE125.after, '0e1c1f3a2b05f3eb5f9acd32b7a55bea28d775411519d41be0401b43d852d20f',
    '2ca9de38c09420fbe8643cd07cac77e1d30bbae0', 'c96b2e1e54dcd862d485873e06d9a9f117c43d5a', RELEASE125.after,
    'f8371c4a0350e8399ae0073042e591fcdaca0e5104cfef599b70c2cb70dff49d',
    'com.fainir.accountaccess.automaticsetup126', 'Account-Access-Automatic-Setup-126')
RELEASE127 = Release('127', '314c85866b85c46e84bec4a1b861ac001d557f775da21061a4bb02e58a644f9f',
    RELEASE126.after, '82b953e0698ee73468c2cff8aa546c5b94368fbf1fe24036e2623d039fee2f06',
    '15ef230b90bf89e5ab3179fa8ffa5a3e5240bdda', '843a1210ecab3d2c8c94586b7a3e790e62940f8b', RELEASE126.after,
    'ac62d0d51ea3e0f1997f6fa34cf547ff4f9a423fac15106ca48976bfb6b9eceb',
    'com.fainir.accountaccess.loginnavigation127', 'Account-Access-Login-Navigation-127')
RELEASE128 = Release('128', '473c73a28ac13345bc626eee0ae30d82a7a984a6e4566a0c332c06b62a8aecaf',
    RELEASE127.after, '7b1eccdab5c75cf80963ee005ecb5dca66e64041acc9f50aa65aa3dc2b8131ba',
    '605a0495345742194a8e82397da25ac9b6bc3e37', '605a0495345742194a8e82397da25ac9b6bc3e37', RELEASE127.after,
    'd5d21bd2f1aaa7e7ed9d83d0a937036998b7f3d285bc2386cddba9fd19818268',
    'com.fainir.accountaccess.harelemail128', 'Account-Access-Harel-Email-128')
RELEASE129 = Release('129', '6dd9129728fd6f51387b307baba3939a8a80de6fc88f9e1a706f3459543a422d',
    RELEASE128.after, 'eed1dc4089428fae0e9e4323fb12676d49681293ae7ca8d84bad324b53311129',
    '8aba52dcd91e7b1fcdcebfe128a47c3e42a84167', '8aba52dcd91e7b1fcdcebfe128a47c3e42a84167', RELEASE128.after,
    'd8f3799c880f1decd9f0c490840bebc42b7885c7758781b8da1bf52a9b7a9b61',
    'com.fainir.accountaccess.opentelemetrysecurity129', 'Account-Access-OpenTelemetry-Security-129')
RELEASE130 = Release('130', '10b5e1b1790875966cf6c5bed84bf9830dd279f5aebe4d50568c263d75c1210b',
    RELEASE128.after, '0602047f0314bd9c608bc18c8dd5acb1d9c08ebe67eb59de321bb2b51ad435a3',
    'dbe99a29fb8e087c6e2265b053872806fe60bcd2', '32c4994dfce52f8607a6acbad23a8350d94dbaef', RELEASE128.after,
    RELEASE129.base_identity, 'com.fainir.accountaccess.brokerstartupsecurity130',
    'Account-Access-Broker-Startup-Security-130', predecessor_build=128)
RELEASE131 = Release('131', '5558850af039b0a1b190e396e6a0df4f06ea87178e242224264bdc4527bedcef',
    RELEASE130.after, 'bcb4a03861f7c9ec0f8f9ca457e1c04bf0b9a65833e532234d9ef54df1d4a84a',
    '38888a0b855b440b156f1421597ab78e22c3d819', '38888a0b855b440b156f1421597ab78e22c3d819', RELEASE130.after,
    '283c045580ef723f41501a37c2b937a8e6d9ebec798b167ffbfecae4b7abefaa',
    'com.fainir.accountaccess.harelsmssecurity131', 'Account-Access-Harel-SMS-Security-131')
RELEASE132 = Release('132', 'bc2b70c8ee5cd555272688b3255f1c78e59033d20e695aee7cdfd6947e7b9433',
    RELEASE130.after, 'f8bfd0bbfb9f69a00db2ef766234646f26efb244dfb3cba47ef5f13884e8ea08',
    'dce945c3acbef05dd2fbb33df15d3fc294103f3e', 'dc17fe8c1c400db584e97dbef3d45e13a657a4e9', RELEASE130.after,
    RELEASE131.base_identity, 'com.fainir.accountaccess.agentsignin132',
    'Account-Access-Agent-Sign-In-132', predecessor_build=130)
RELEASE136 = Release('136', '737c6b30e158e448875dc5d1b73f881f4085a65b908d64f9a2728f63fd5d23d7',
    RELEASE130.after, '6e74a0903cf16b7fdcf8ef7b816358e398c5414a08469424315bac6b1a740cb5',
    'ce90f3203c6fd3329480493e42ffd3c5651da998', '04f23013cfab482f0cbea81718713b7ecd1233e4', RELEASE130.after,
    RELEASE131.base_identity, 'com.fainir.accountaccess.savedsignin136',
    'Account-Access-Saved-Sign-In-136', predecessor_build=130)
RELEASE137 = Release('137', '660dd4ea9312c8b306962fa419245937a07558f2a72ad9baf8346eb9270f3c8f',
    RELEASE136.after, 'd21c66a12f8a0789a65f6c0091fb7ffd6eabbd2c0ee8ee9a40cf04b1a18e6b64',
    '7d7e3536599708bc025753e5e7a3ac06c1461825', '3c718d3041739bbb1b6234f430853b4f38d56c94', RELEASE136.after,
    '6058b70245a450fb2388124397d8d91bf677bfda809778ac78011662f9f5445c',
    'com.fainir.accountaccess.smsrecovery137', 'Account-Access-SMS-Recovery-137', predecessor_build=136)
RELEASE138 = Release('138', '6f3d049ca06dc857b67dcd80b6b2bc48857a550506704472567f5274e6d12d12',
    RELEASE137.after, '8e9e91b0201d4473d83c16b2663cb0bcfb6470ea1dd6e72d379c7dad2a64a194',
    'ddc6b21392bc4ce9bb1e86eb75a06d4459df4c8a', 'b5f92ad0503a330c34d7c4d3ce6705ded9d9050b', RELEASE137.after,
    '9a12e4263ecc876bebb9cf41dd187775644643f52a73ec53b3037fea91087758',
    'com.fainir.accountaccess.automaticsetup138', 'Account-Access-Automatic-Setup-138', predecessor_build=137)
RELEASE139 = Release('139', '793fe96be89631ce993ddbd42ff682ba5520d5822673a2409d4d02fa9f8c9c8a',
    RELEASE138.after, 'b517f4d10cf1eb9ada95134571487395fddc90d49c62b403fb15d1f05bdd6527',
    '1fa551fef70f711fb04c11e344705f0cbf1fcca3', '7dc82598785ab9fc7ad906092b3800b237002797', RELEASE138.after,
    '3fd41ad2926cc319711f15f21f4453fa573beb2cd243a22fd926577308685318',
    'com.fainir.accountaccess.websitesignin139', 'Account-Access-Website-Sign-In-139', predecessor_build=138)
RELEASE140 = Release('140', '14717d4150d1fe7f1012fbd0903ec8c198bba32ea67bb2f27efb196394e75337',
    RELEASE139.after, '50e34c5feb6a9c52342b7405cb459ee7e1e397f4ad3f00df4457fa02710a5cdf',
    '209003165de427f7b184517b12623280fb0b4aaa', '9b021c222272d51951d0064183de0bb333802093', RELEASE139.after,
    '572958ef30f4b377ff896548902924183099b0326d64df725cd119c198b585b4',
    'com.fainir.accountaccess.websiteimport140', 'Account-Access-Website-Import-140', predecessor_build=139)
RELEASE141 = Release('141', '1fab36d3291fd30e33a92c0ace10c7f578f2eee022ef170a6f2271df0d380ab2',
    RELEASE140.after, 'ef3b212f75709b74622fa9c69002063574bc4666c0c207a40a16fe6212442288',
    '2593bc7d955cc67bad82e2b514f3cf74c3b002b5', '660a5c860c9b42140d97daa6f7279781bbff15ae', RELEASE140.after,
    '509e909dd988f1e7219b03fbb9656181ed83d9360205da56e8c68433a0bb8458',
    'com.fainir.accountaccess.serviceupdate141', 'Account-Access-Service-Update-141', predecessor_build=140)
RELEASE142 = Release('142', 'c2ecaf1335e885807a6d8e973b84f68f69613d54d1223525adba65b140d31d10',
    RELEASE141.after, 'f2a512405a39a16f0e006c3438587a8a0d8fbd1ccd4c7904d68cc0672f1666e2',
    '7a5188f754c5674ea901f490d3f787f42c57ec2f', '9486a78af68529487e0eed80199e3a3cd1b88aa3', RELEASE141.after,
    'b8f7621cdeadbf5f27792e57d8792ebff77c9daeb5b0d643cb3521f5df3e58e9',
    'com.fainir.accountaccess.serviceresponse142', 'Account-Access-Service-Response-142', predecessor_build=141)
RELEASE143 = Release('143', '05a411c7ca7f83b357d4c7b27180424ad1590a9efe66cdd72a5960d0fab14d53',
    RELEASE142.after, 'ae500a9c0cd1a43cec516678d833a47609554a3ec9e0ace133a613cc662ab3b8',
    '0e4674530ba4672df2f784e873be15e55cfebd28', '926c0cee2534e571343ce747f1e5f9a0ff1fee4b', RELEASE142.after,
    '1a2d0d9c11dfc0c338da2729802c00aefb97d3c034f86caeb52a4aa1db57fcb5',
    'com.fainir.accountaccess.secondstep143', 'Account-Access-Second-Step-143', predecessor_build=142)
RELEASE144 = Release('144', '7bc571a3f214956e6531998abdc7834687fd17a150da2f2d435d35c6d94dc229',
    RELEASE143.after, '48318d1b41586fb619f43a11c4b984db259e4c7a5f5c102fd80d5ddbb8b13927',
    '07522a821a787478156a1560b93ec41112872cfb', 'f5f5d1163af265a1f75e86cae8e6c159aff96dc9', RELEASE143.after,
    'da2e13381ab94dd8df8301ff507fc978021a01a72c4712b3115b7cfe6c8429bd',
    'com.fainir.accountaccess.ownercheck144', 'Account-Access-Owner-Check-144', predecessor_build=143)
RELEASE145 = Release('145', 'b50a39b9ab37cf5f86de2d6d2bba5c441643a004df7619f2779106ace584735e',
    RELEASE144.after, '17ad7d71905b4a1d54ece3e5d392bea0d09894b971721eb78a1800ca2d4a020d',
    '35220ad9f96e7b17c8b098b6056d623e0e0c26e6', 'bf6e689f85c7c2a2f2c0645b86d0bafb67a7a7f0', RELEASE144.after,
    '08283285269ded7e9391118670aca10ce2b370dcc19e8cff5990910b2b24eb2f',
    'com.fainir.accountaccess.authenticator145', 'Account-Access-Authenticator-145', predecessor_build=144)
LOCAL_SIGNIN_RELEASES = {'136', '137', '138', '139', '140', '141', '142', '143', '144', '145'}
SIGNIN_RELEASES = {'132'} | LOCAL_SIGNIN_RELEASES
RELEASES = {'120': RELEASE120, '121': RELEASE121, '122': RELEASE122, '123': RELEASE123,
            '124': RELEASE124, '125': RELEASE125, '126': RELEASE126, '127': RELEASE127,
            '128': RELEASE128, '129': RELEASE129, '130': RELEASE130, '131': RELEASE131, '132': RELEASE132,
            '136': RELEASE136, '137': RELEASE137, '138': RELEASE138, '139': RELEASE139, '140': RELEASE140,
            '141': RELEASE141, '142': RELEASE142, '143': RELEASE143, '144': RELEASE144, '145': RELEASE145}


def require(value: bool, reason: str) -> None:
    if not value:
        raise ValueError(reason)


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def file_digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def publish_package(source: Path, destination: Path, expected_sha256: str) -> Path:
    """Publish a fully qualified package atomically without replacing a prior release."""
    source_info = source.lstat()
    require(stat.S_ISREG(source_info.st_mode) and source_info.st_uid == os.getuid(),
        "publish_source_invalid")
    require(re.fullmatch(r"[a-f0-9]{64}", expected_sha256) is not None,
        "publish_digest_invalid")
    parent = destination.parent.absolute()
    parent_info = parent.lstat()
    require(stat.S_ISDIR(parent_info.st_mode) and parent_info.st_uid == os.getuid(),
        "publish_destination_parent_invalid")
    destination = parent / destination.name
    require(not os.path.lexists(destination), "publish_destination_exists")

    with source.open("rb") as incoming:
        descriptor, temporary_name = tempfile.mkstemp(prefix=f".{destination.name}.",
            suffix=".publishing", dir=parent)
        temporary = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "wb") as outgoing:
                shutil.copyfileobj(incoming, outgoing, length=8 * 1024 * 1024)
                outgoing.flush()
                os.fsync(outgoing.fileno())
            os.chmod(temporary, 0o644, follow_symlinks=False)
            require(file_digest(temporary) == expected_sha256, "publish_copy_digest_mismatch")
            # Hard-link creation is atomic and fails if another file appeared at destination.
            os.link(temporary, destination, follow_symlinks=False)
            os.unlink(temporary)
            directory_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
            require(file_digest(destination) == expected_sha256, "publish_final_digest_mismatch")
            return destination
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass


def encoded(value) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def run(argv, *, timeout=120, cwd=ROOT):
    return subprocess.run(list(map(str, argv)), cwd=cwd, stdin=subprocess.DEVNULL,
        capture_output=True, timeout=timeout, check=False)


def checked(argv, *, timeout=120, cwd=ROOT):
    result = run(argv, timeout=timeout, cwd=cwd)
    require(result.returncode == 0, "command_failed:" + Path(str(argv[0])).name)
    return result.stdout


def validate_compile_run(metadata, source):
    require(metadata.get('head_sha') == source and metadata.get('status') == 'completed'
        and metadata.get('conclusion') == 'success'
        and metadata.get('path') == '.github/workflows/mac-release-native-review.yml'
        and metadata.get('repository', {}).get('full_name') == REPOSITORY,
        'compiled_helper_run_not_qualified')


REPOSITORY = 'fainir/account-access'


def reviewed_ci_helper(run_id, source, destination, *, artifact_name='release-compiled-updater'):
    """Accept only our successful exact-commit compiler workflow's artifact."""
    require(type(run_id) is int and run_id > 0, 'compiled_helper_run_invalid')
    base = f'repos/{REPOSITORY}/actions/runs/{run_id}'
    metadata = json.loads(checked(['gh', 'api', '--hostname', 'github.com', base], timeout=60))
    validate_compile_run(metadata, source)
    assets = json.loads(checked(['gh', 'api', '--hostname', 'github.com', base + '/artifacts'], timeout=60))
    require(artifact_name in {'release-compiled-updater', 'release-compiled-updater-121',
                             'release-compiled-updater-122', 'release-compiled-updater-123',
                             'release-compiled-updater-124', 'release-compiled-updater-125',
                             'release-compiled-updater-126', 'release-compiled-updater-127',
                             'release-compiled-updater-128'},
            'compiled_helper_artifact_invalid')
    candidates = [item for item in assets['artifacts'] if item['name'] == artifact_name]
    require(len(candidates) == 1 and candidates[0].get('expired') is False, 'compiled_helper_artifact_missing')
    asset = candidates[0]
    require(type(asset['id']) is int and 0 < asset['size_in_bytes'] <= 16 * 1024 * 1024,
            'compiled_helper_artifact_invalid')
    raw = checked(['gh', 'api', '--hostname', 'github.com',
                   f'repos/{REPOSITORY}/actions/artifacts/{asset["id"]}/zip'], timeout=180)
    require(len(raw) <= 16 * 1024 * 1024 and asset.get('digest') == 'sha256:' + digest(raw),
            'compiled_helper_archive_digest_mismatch')
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        require(archive.namelist() == ['AccountAccess-runtimeupgrade'], 'compiled_helper_archive_inventory_invalid')
        info = archive.infolist()[0]
        require(0 < info.file_size <= 16 * 1024 * 1024, 'compiled_helper_binary_invalid')
        destination.write_bytes(archive.read(info))
    destination.chmod(0o755)


def expanded_script_resource_names(scripts: Path) -> set[str]:
    require(scripts.is_dir() and not scripts.is_symlink(), "signed_scripts_directory_missing")
    entries = list(scripts.iterdir())
    require(len(entries) == len(RESOURCE_NAMES), "signed_script_resource_count_mismatch")
    for path in entries:
        info = path.lstat()
        if path.name == "TargetImage":
            require(stat.S_ISDIR(info.st_mode), "signed_target_image_invalid")
        else:
            require(stat.S_ISREG(info.st_mode), "signed_script_resource_invalid")
    return {path.name for path in entries}


def read_owned_bytes(path: Path, maximum: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0))
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and info.st_size <= maximum, "unsafe_public_input")
        raw = bytearray()
        while len(raw) <= maximum:
            chunk = os.read(fd, min(1024 * 1024, maximum + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        after = os.fstat(fd)
        require(len(raw) <= maximum, "public_input_too_large")
        require(len(raw) == info.st_size and (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns) == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
            after.st_ctime_ns), "public_input_changed_during_read")
        return bytes(raw)
    finally:
        os.close(fd)


def read_json(path: Path, maximum: int):
    return json.loads(read_owned_bytes(path, maximum))


def git_bytes(*args) -> bytes:
    result = checked(["git", *args], timeout=60)
    return result


def verify_target_sources(release, files):
    """Compare installed module names to the reviewed source, including the bundled agent."""
    prefix = release.target_source + ':'
    mapped = {}
    if release.number in LOCAL_SIGNIN_RELEASES:
        # Only the sign-in script has a different Python path in the wheel.
        source = 'integrations/account-signin/scripts/signin.py'
        destination = 'account_access/skills/account-signin/scripts/signin.py'
        metadata = tomllib.loads(git_bytes('show', prefix + 'pyproject.toml').decode())
        includes = metadata['tool']['hatch']['build']['targets']['wheel']['force-include']
        require(includes.get(source) == destination and destination in files
                and source not in files, 'signin_command_source_mismatch')
        mapped[destination] = source
    require(all(digest(git_bytes('show', prefix + mapped.get(name, name))) == file_hash
                for name, file_hash in files.items()), 'target_source_files_mismatch')


def public_payload_inventory(root: Path):
    nodes = {}
    require(root.is_dir() and not root.is_symlink(), "target_support_root_invalid")
    for current, directories, files in os.walk(root, topdown=True, followlinks=False):
        base = Path(current)
        info = base.lstat()
        require(stat.S_ISDIR(info.st_mode), "target_payload_symlink_refused")
        relative = base.relative_to(root).as_posix()
        if relative == ".":
            relative = ""
        nodes[relative] = {"kind": "directory", "mode": stat.S_IMODE(info.st_mode)}
        for name in list(directories):
            path = base / name
            child = path.lstat()
            if stat.S_ISLNK(child.st_mode):
                nodes[path.relative_to(root).as_posix()] = {"kind": "symlink", "target": os.readlink(path)}
                directories.remove(name)
            else:
                require(stat.S_ISDIR(child.st_mode), "target_payload_node_invalid")
        for name in files:
            path = base / name
            child = path.lstat()
            relative_file = path.relative_to(root).as_posix()
            if stat.S_ISLNK(child.st_mode):
                nodes[relative_file] = {"kind": "symlink", "target": os.readlink(path)}
            else:
                require(stat.S_ISREG(child.st_mode) and child.st_size <= 1024**3, "target_payload_file_invalid")
                nodes[relative_file] = {"kind": "file", "mode": stat.S_IMODE(child.st_mode),
                    "size": child.st_size, "sha256": file_digest(path)}
    return nodes


def expected_sparse_nodes(plan: dict, after: dict):
    image = runpy.run_path(str(ROOT / "macos/full_image_update.py"))
    tree = after["roots"][image["SUPPORT"]]
    included = {""}
    for unit in plan["units"]:
        if unit["kind"] == "public_tree":
            if unit["after"] is not None:
                included.update(unit["after"])
        elif unit["after"] is not None:
            included.add(unit["path"])
    for path in tuple(included):
        parts = path.split("/") if path else []
        for count in range(1, len(parts)):
            included.add("/".join(parts[:count]))
    require(included <= tree.keys(), "sparse_plan_path_absent_from_target")
    return {path: tree[path] for path in included}


def updater_payload_nodes(plan: dict, after: dict):
    planned = expected_sparse_nodes(plan, after)
    tree = after["roots"][SUPPORT_RELATIVE_ROOT]
    owner_bundle = {path: node for path, node in tree.items()
        if path == "owner.app" or path.startswith("owner.app/")}
    require(owner_bundle.get("owner.app", {}).get("kind") == "directory"
        and owner_bundle.get("owner.app/Contents/_CodeSignature/CodeResources", {}).get("kind") == "file",
        "target_owner_bundle_signature_resources_missing")
    require(all(node["kind"] in {"directory", "file"} for node in owner_bundle.values()),
        "target_owner_bundle_link_refused")
    require(all(path not in planned or planned[path] == node for path, node in owner_bundle.items()),
        "owner_bundle_plan_conflict")
    trust_paths = ['bin', 'bin/AccountAccess-broker', 'bin/AccountAccess-bootstrap',
                   'bin/AccountAccess-installerverify']
    require(tree.get('bin', {}).get('kind') == 'directory'
        and all(tree.get(path, {}).get('kind') == 'file' for path in trust_paths[1:]),
        'target_payload_trust_anchors_missing')
    return planned, planned | owner_bundle | {path: tree[path] for path in trust_paths}


def create_sparse_directories(target_image: Path, inventory: dict[str, dict]) -> None:
    support = target_image / SUPPORT_RELATIVE
    for relative, node in sorted(inventory.items(), key=lambda row: (row[0].count("/"), row[0])):
        if node["kind"] != "directory":
            continue
        path = support / relative if relative else support
        if os.path.lexists(path):
            info = path.lstat()
            require(stat.S_ISDIR(info.st_mode), "sparse_directory_attachment_refused")
        else:
            path.mkdir(mode=node["mode"], parents=False)
        require(not path.is_symlink(), "sparse_directory_symlink_refused")
        os.chmod(path, node["mode"], follow_symlinks=False)


def materialize_sparse_target(source_image: Path, target_image: Path,
        inventory: dict[str, dict]) -> tuple[Path, int]:
    """Move only planned public nodes from a verified image into the updater resource."""
    source_support = source_image / SUPPORT_RELATIVE
    target_support = target_image / SUPPORT_RELATIVE
    require(source_image.is_dir() and not source_image.is_symlink(), "target_public_image_invalid")
    require(not os.path.lexists(target_image), "sparse_target_already_exists")

    # The update helper consumes a root-shaped PublicImage. Preserve the two
    # ordinary public parent directories while omitting unrelated app roots.
    target_image.mkdir(mode=0o755)
    for relative in ("Library", "Library/Application Support"):
        source = source_image / relative
        target = target_image / relative
        info = source.lstat()
        require(stat.S_ISDIR(info.st_mode), "target_public_parent_invalid")
        target.mkdir(mode=stat.S_IMODE(info.st_mode))

    create_sparse_directories(target_image, inventory)
    for relative, node in sorted(inventory.items()):
        source = source_support / relative if relative else source_support
        if node["kind"] == "directory":
            require(stat.S_ISDIR(source.lstat().st_mode), "sparse_source_directory_refused")
            continue
        target = target_support / relative
        source_info = source.lstat()
        require(not target.parent.is_symlink(), "sparse_target_parent_symlink_refused")
        if node["kind"] == "file":
            require(stat.S_ISREG(source_info.st_mode), "sparse_source_file_invalid")
            shutil.copy2(source, target, follow_symlinks=False)
        elif node["kind"] == "symlink":
            require(stat.S_ISLNK(source_info.st_mode) and os.readlink(source) == node["target"],
                "sparse_source_symlink_mismatch")
            os.symlink(node["target"], target)
        else:
            raise ValueError("sparse_source_node_invalid")

    actual = public_payload_inventory(target_support)
    require(actual == inventory, "sparse_target_inventory_mismatch")
    return target_support, sum(node.get("size", 0) for node in actual.values())


def extract_sparse_target(public: Path, scripts: Path, target_manifest: dict, plan: dict):
    require(public.is_dir() and not public.is_symlink(), "target_public_image_missing")
    planned_inventory, resource_inventory = updater_payload_nodes(plan, target_manifest)
    require({path.name for path in public.iterdir()} == {"Applications", "Library"},
        "target_public_image_root_mismatch")
    applications = public / "Applications"
    require(stat.S_ISDIR(applications.lstat().st_mode), "target_public_applications_invalid")
    require({path.name for path in applications.iterdir()} == {"Account Access.app"},
        "target_public_applications_inventory_mismatch")
    support = public / SUPPORT_RELATIVE
    for relative in ("Library", "Library/Application Support", SUPPORT_RELATIVE):
        require(stat.S_ISDIR((public / relative).lstat().st_mode), "target_public_support_parent_invalid")
    target_support_manifest = target_manifest["roots"][SUPPORT_RELATIVE_ROOT]
    require(public_payload_inventory(support) == target_support_manifest,
        "target_public_image_manifest_mismatch")
    app_link = public / "Applications" / "Account Access.app"
    app_node = target_manifest["roots"].get("/Applications/Account Access.app", {}).get("")
    require(app_node is not None and app_node.get("kind") == "symlink" and app_link.is_symlink()
        and os.readlink(app_link) == app_node.get("target"), "target_public_app_link_mismatch")
    target_image = scripts / "TargetImage"
    support, _resource_bytes = materialize_sparse_target(public, target_image, resource_inventory)
    plan_bytes = sum(node.get("size", 0) for node in planned_inventory.values())
    return (target_image, support, len(planned_inventory), plan_bytes,
        len(resource_inventory) - len(planned_inventory), resource_inventory)


def source_inputs(shared):
    names = ["macos/" + item for item in shared["DEPENDENCIES"]]
    names += ["macos/FullImageInstalledIO.swift", "macos/FullImagePredecessorAuthority.swift",
        "macos/RuntimeUpgradeMain.swift", "macos/ComponentUpdate.swift", *shared["FRAGMENTS"]]
    require(len(names) == len(set(names)), "duplicate_compiler_source")
    return {name: (ROOT / name).read_bytes() for name in names}


def verify_qa(args, sources, plan, *, release=RELEASE120):
    shared = read_json(args.shared_qa, 16 * 1024 * 1024)
    runtime = read_json(args.runtime_qa, 8 * 1024 * 1024)
    direct = read_json(args.direct_qa, 8 * 1024 * 1024)
    require(shared.get("status") == "PASSED" and shared.get("sources_stable") is True
        and shared.get("guarded_main_refusals") == 6 and shared.get("production_ready") is False,
        "shared_native_qa_not_qualified")
    require(runtime.get("status") == "PASSED" and runtime.get("result", {}).get("checks") == 72
        and runtime.get("installed_reads") is False and runtime.get("production_ready") is False,
        "runtime_native_qa_not_qualified")
    require(direct.get("status") == "PASSED"
        and direct.get("native", {}).get("units") == len(plan["units"])
        and direct.get("native", {}).get("changed_nodes") == len(plan["changed"])
        and direct.get("production_ready") is False,
        "direct_native_qa_not_qualified")
    all_hashes = {}
    for report in (shared, runtime, direct):
        for name, value in report.get("source_sha256", {}).items():
            if name in sources:
                require(all_hashes.setdefault(name, value) == value, "qa_source_hashes_disagree")
    for name, raw in sources.items():
        require(all_hashes.get(name) == digest(raw), "qa_does_not_match_build_source")
    require(direct.get("public_inputs_sha256", {}).get("plan.json") == release.plan,
        "direct_qa_plan_mismatch")
    require(plan["managed_by"] == "account-access-exact-installed-runtime-delta-v1",
        "direct_plan_marker_mismatch")
    return shared, runtime, direct


def prepare_updater_sources(sources, shared, source_plan, code, *, release=RELEASE120):
    code.mkdir(mode=0o700)
    paths = []
    for name, raw in sources.items():
        if name == "macos/ComponentUpdate.swift" or name in shared["FRAGMENTS"]:
            continue
        target = code / Path(name).name
        target.write_bytes(raw)
        paths.append(str(target))
    composed = code / "ComponentUpdate.swift"
    composed.write_bytes(b"\n".join([sources["macos/ComponentUpdate.swift"],
        *(sources[fragment] for fragment in shared["FRAGMENTS"])]))
    paths.append(str(composed))
    source_files = ",".join(json.dumps(key) + ":" + json.dumps(value)
        for key, value in sorted(source_plan["target_source_files"].items()))
    compiled_pins = code / "CompiledPins.swift"
    compiled_pins.write_bytes(shared["DUMMY_COMPILED_PINS"] + (
        "\nenum RuntimeUpgradeCompiledPins { static let value = RuntimeUpgradeSource.Pins("
        f'planSHA256: "{release.plan}", beforeSHA256: "{release.before}", afterSHA256: "{release.after}", '
        f'repairPlan: "{"0" * 64}", repairSource: "{"0" * 40}", targetSource: "{release.target_source}", '
        f"sourceFiles: [{source_files}], direct: true) }}\n").encode())
    paths.append(str(compiled_pins))
    return paths


def verify_target_qualification(report, release, plan):
    predecessor = release.predecessor_build if release.predecessor_build is not None else int(release.number) - 1
    common = (report.get('status') == 'TARGET_IMAGE_QUALIFIED'
        and report.get('owner_app_build') == int(release.number)
        and report.get('source_image_build') == predecessor
        and report.get('builder_commit') == release.image_builder
        and report.get('target_source_commit') == release.target_source
        and report.get('project_wheel_sha256') == plan['project_wheel_sha256'])
    if release.number == '120':
        qualified = (report.get('source_manifest_sha256') == release.image_base
            and report.get('source_image_unchanged') is True
            and report.get('target_manifest_sha256') == release.after
            and report.get('native_manifest_preflight') is True
            and report.get('installed') is False and report.get('installer_executed') is False
            and report.get('native_payload_audit', {}).get('publisher_signatures_verified') is True)
    elif release.number == '121':
        from scripts.build_jit_update_image import JIT, JIT_ROLES
        qualified = (report.get('base_manifest_sha256') == release.image_base
            and report.get('manifest_sha256') == release.after
            and report.get('publisher_sandboxed_browser_execution') is True
            and report.get('native_audit', {}).get('publisher_signatures_verified') is True
            and report.get('installed_paths_changed') is False and report.get('account_data_used') is False
            and report.get('jit_roles') == sorted(JIT_ROLES) and report.get('entitlements') == JIT)
    elif release.number in {'122', '123', '124', '125', '126', '127', '128', '129', '130', '131'} | SIGNIN_RELEASES:
        from scripts.build_jit_update_image import JIT_ROLES
        # From 141 the background service comes from the same commit as the app.
        carried = release.number in SIGNIN_RELEASES - {'141', '142', '143', '144', '145'}
        native_source = RELEASE131.target_source if carried else release.target_source
        qualified = (report.get('base_manifest_sha256') == release.image_base
            and report.get('manifest_sha256') == release.after
            and report.get('owner_source_commit') == release.target_source
            and report.get('native_source_commit') == native_source
            and report.get('native_dependency_bytes_unchanged') is True
            and report.get('publisher_sandboxed_browser_execution') is True
            and report.get('native_audit', {}).get('publisher_signatures_verified') is True
            and report.get('jit_roles') == sorted(JIT_ROLES)
            and report.get('installed_paths_changed') is False and report.get('account_data_used') is False)
        if release.number in {'129', '130'}:
            from scripts.build_owner_routes_update_image import OTEL_AFTER, OTEL_PATCHED
            qualified = (qualified and report.get('opentelemetry_api_version') == OTEL_AFTER
                and report.get('opentelemetry_wheel_sha256') == OTEL_PATCHED)
        if release.number in SIGNIN_RELEASES:
            # The recovered 136 runtime still carries the native binaries from 131.
            dependency = {'137': RELEASE136, '138': RELEASE137, '139': RELEASE138, '140': RELEASE139,
                          '141': RELEASE140, '142': RELEASE141, '143': RELEASE142, '144': RELEASE143, '145': RELEASE144}.get(release.number, RELEASE131)
            qualified = qualified and report.get('dependency_manifest_sha256') == dependency.after
            qualified = qualified and (report.get('service_programs_replaced') is True) == (release.number in {'141', '142', '143', '144', '145'})
        if release.number == '131' or release.number in SIGNIN_RELEASES:
            from scripts.build_owner_routes_update_image import FILELOCK_AFTER, FILELOCK_PATCHED
            qualified = (qualified and report.get('filelock_version') == FILELOCK_AFTER
                and report.get('filelock_wheel_sha256') == FILELOCK_PATCHED)
    else:
        qualified = False
    require(common and qualified, 'target_image_qualification_mismatch')


def verify_publisher_options(args, release):
    if release.number in LOCAL_SIGNIN_RELEASES:
        require((args.application_identity, args.installer_identity, args.notary_profile)
                == (APPLICATION_IDENTITY, INSTALLER_IDENTITY, NOTARY_PROFILE),
                'unreviewed_publisher_settings')
        require(getattr(args, 'compiled_run', None) is None, 'local_compilation_required')


def verify_installer_publisher(signature):
    # pkgutil numbers the leaf certificate first. A later issuer or package
    # name containing the expected text cannot identify the signer.
    leaf = [line.strip() for line in signature.splitlines() if line.strip().startswith(b'1. ')]
    require(leaf == [b'1. ' + INSTALLER_IDENTITY.encode('ascii')], 'unexpected_installer_publisher')


def verify_notarized_installer(command, package, release, *, published=False):
    """Check the same stapled bytes without resubmitting or re-signing them."""
    prefix = 'published-' if published else ''
    failure = 'published_package_trust_missing' if published else 'signed_package_trust_missing'
    expected = file_digest(package)
    command(prefix + 'staple-verify', ['/usr/bin/xcrun', 'stapler', 'validate', '-v', package], timeout=120)
    command(prefix + 'gatekeeper', ['/usr/sbin/spctl', '--assess', '--type', 'install',
            '--ignore-cache', '--no-cache', '--verbose', package], timeout=120)
    # Immediately after stapling, pkgutil can omit the notary line even when
    # the ticket and Gatekeeper pass. Retry only this missing observation.
    for attempt in range(2):
        label = prefix + 'package-signature' + ('-recheck' if attempt else '')
        signature = command(label, ['/usr/sbin/pkgutil', '--check-signature', package], timeout=60)
        if release.number in LOCAL_SIGNIN_RELEASES:
            verify_installer_publisher(signature)
        require(b'Developer ID Installer' in signature, failure)
        lines = [line.strip() for line in signature.splitlines() if line.strip().startswith(b'Notarization:')]
        if lines or attempt:
            require(lines == [b'Notarization: trusted by the Apple notary service'], failure)
            break
        time.sleep(1)
    require(file_digest(package) == expected, 'installer_changed_during_validation')
    return expected


def review_signin_installer(scripts, revision, *, release=RELEASE132):
    """Bind the local publisher's separate notarization decision to the staged update."""
    from scripts.build_signin_update_image import publisher_revision, review_window

    require(publisher_revision() == revision, 'publisher_revision_changed')
    tested = public_payload_inventory(scripts)
    if release in (RELEASE136, RELEASE137, RELEASE138, RELEASE139, RELEASE140, RELEASE141, RELEASE142, RELEASE143, RELEASE144, RELEASE145):
        approved = review_window(installer=True, build=int(release.number),
                                 installer_plan=scripts / 'RuntimeUpgradePlan.json')
    else:
        require(release == RELEASE132, 'unqualified_signin_installer')
        approved = review_window(installer=True)
    require(approved, 'publisher_cancelled')
    require(public_payload_inventory(scripts) == tested, 'installer_inputs_changed')
    require(publisher_revision() == revision, 'publisher_revision_changed')


def build(args):
    release = RELEASES[getattr(args, 'release', '120')]
    verify_publisher_options(args, release)
    require(sys.platform == "darwin" and os.getuid() == os.geteuid() != 0, "ordinary_mac_required")
    require(re.fullmatch(r"[a-f0-9]{40}", args.source) is not None, "source_revision_invalid")
    require(git_bytes("rev-parse", "HEAD").decode().strip() == args.source, "source_revision_mismatch")
    require(git_bytes("status", "--porcelain").strip() == b"", "source_tree_not_clean")
    output = args.output.absolute()
    require(output.parent.is_dir() and not os.path.lexists(output), "output_must_be_new")
    plan_raw = read_owned_bytes(args.plan, 34 * 1024 * 1024)
    require(digest(plan_raw) == release.plan, "plan_hash_mismatch")
    require(re.fullmatch(r"[A-F0-9]{40}", args.application_identity) is not None, "application_identity_invalid")
    shared = runpy.run_path(str(ROOT / "scripts/mac_full_image_installed_probe.py"))
    sources = source_inputs(shared)
    for name, raw in sources.items():
        require(git_bytes("show", args.source + ":" + name) == raw, "source_not_committed")
    source_plan = json.loads(plan_raw)
    shared_qa, runtime_qa, direct_qa = verify_qa(args, sources, source_plan, release=release)
    before_raw = read_owned_bytes(args.base_manifest, 16 * 1024 * 1024)
    old_identity_raw = read_owned_bytes(args.base_identity, 8192)
    require(digest(before_raw) == release.before, "base_manifest_mismatch")
    require(digest(old_identity_raw) == release.base_identity,
        "base_identity_mismatch")
    import sys as _sys
    _sys.path.insert(0, str(ROOT))
    from macos import direct_runtime_upgrade_plan as direct_planner
    output.mkdir(mode=0o700)
    commands = []
    def command(label, argv, timeout=900, cwd=ROOT):
        result = run(argv, timeout=timeout, cwd=cwd)
        (output / (label + ".stdout")).write_bytes(result.stdout[:4 * 1024 * 1024])
        (output / (label + ".stderr")).write_bytes(result.stderr[:4 * 1024 * 1024])
        commands.append({"name": label, "exit_code": result.returncode})
        (output / "commands.json").write_bytes(encoded(commands))
        require(result.returncode == 0, "build_step_failed:" + label)
        return result.stdout
    target_image = args.target_image.absolute()
    target_manifest_path = args.target_manifest.absolute()
    target_qualification_raw = read_owned_bytes(args.target_qualification, 2 * 1024 * 1024)
    target_qualification = json.loads(target_qualification_raw)
    verify_target_qualification(target_qualification, release, source_plan)
    require(target_image.is_dir() and not target_image.is_symlink()
        and {path.name for path in target_image.iterdir()} == {"Applications", "Library"},
        "target_public_image_missing")
    after_raw = read_owned_bytes(target_manifest_path, 16 * 1024 * 1024)
    require(digest(after_raw) == release.after, "target_manifest_missing_or_mismatched")
    after = json.loads(after_raw)
    verify_target_sources(release, source_plan["target_source_files"])
    scripts = output / "scripts"
    scripts.mkdir(mode=0o700)
    (scripts / "RuntimeUpgradePlan.json").write_bytes(plan_raw)
    (scripts / "BaseManifest.json").write_bytes(before_raw)
    (scripts / "TargetManifest.json").write_bytes(after_raw)
    (scripts / "BaseIdentity.json").write_bytes(old_identity_raw)
    (_, support, sparse_nodes, sparse_bytes, owner_bundle_nodes,
        updater_payload_inventory) = extract_sparse_target(target_image, scripts, after, source_plan)
    command("target-owner-signature", ["/usr/bin/codesign", "--verify", "--strict", "--verbose=2",
        support / "owner.app"], timeout=120)
    new_identity_raw = (support / "package-identity.json").read_bytes()
    direct_planner.parse(plan_raw, expected_sha256=release.plan, before_manifest=before_raw,
        after_manifest=after_raw, old_identity=old_identity_raw, new_identity=new_identity_raw,
        source_files=source_plan["target_source_files"], release=release.number)
    (scripts / "TargetIdentity.json").write_bytes(new_identity_raw)
    require((support / "package-identity.json").read_bytes() == new_identity_raw,
        "target_identity_payload_mismatch")
    paths = prepare_updater_sources(sources, shared, source_plan, output / "source", release=release)
    helper = scripts / "AccountAccess-runtimeupgrade"
    if getattr(args, 'compiled_run', None) is not None:
        reviewed_ci_helper(args.compiled_run, args.source, helper,
            artifact_name='release-compiled-updater' if release.number == '120' else 'release-compiled-updater-' + release.number)
        command('compiled-helper-architecture', ['/usr/bin/lipo', '-verify_arch', 'arm64', helper])
    else:
        command("compile-updater", ["/usr/bin/xcrun", "swiftc", "-j", "2", "-O", "-whole-module-optimization",
            "-parse-as-library", "-warnings-as-errors", "-D", "ACCOUNT_ACCESS_RUNTIME_UPGRADE_MAIN",
            "-target", "arm64-apple-macos14", "-module-cache-path", output / "module-cache",
            "-framework", "Foundation", "-framework", "CryptoKit", "-framework", "Security", *paths, "-o", helper], timeout=1800)
    helper.chmod(0o755)
    if release.number in SIGNIN_RELEASES:
        print('Updater checks passed. Waiting for local installer signing and Apple submission approval.', flush=True)
        review_signin_installer(scripts, args.source, release=release)
    command("sign-updater", ["/usr/bin/codesign", "--force", "--options", "runtime", "--timestamp", "--identifier",
        HELPER_ID, "--sign", args.application_identity, helper], timeout=180)
    command("verify-updater-signature", ["/usr/bin/codesign", "--verify", "--strict", "-R=anchor apple generic and identifier "
        f'"{HELPER_ID}" and certificate leaf[subject.OU] = "{TEAM}" and !(entitlement["com.apple.security.get-task-allow"] exists)',
        helper], timeout=120)
    refusal = run([helper], timeout=30)
    (output / "ordinary-refusal.stdout").write_bytes(refusal.stdout)
    (output / "ordinary-refusal.stderr").write_bytes(refusal.stderr)
    require(refusal.returncode == 78 and refusal.stdout == b'{"schema":1,"status":"REFUSED","reason":"runtime_upgrade_installer_context_required"}\n'
        and refusal.stderr == b"", "ordinary_helper_refusal_mismatch")
    postinstall = b'''#!/bin/sh
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 077
[ "$(/usr/bin/id -u)" = 0 ] && [ "${3:-}" = / ] || exit 1
AC_PACKAGE_SCRIPTS=$(CDPATH= cd "$(/usr/bin/dirname "$0")" && /bin/pwd -P)
exec "$AC_PACKAGE_SCRIPTS/AccountAccess-runtimeupgrade"
'''
    (scripts / "postinstall").write_bytes(postinstall)
    (scripts / "postinstall").chmod(0o755)
    command("postinstall-syntax", ["/bin/sh", "-n", scripts / "postinstall"], timeout=30)
    require({path.name for path in scripts.iterdir()} == RESOURCE_NAMES, "installer_resource_inventory_mismatch")
    raw_pkg = output / "unsigned.pkg"
    command("package-resources", ["/usr/bin/pkgbuild", "--nopayload", "--identifier", release.component_id,
        "--version", "0.8.0", "--scripts", scripts, raw_pkg], timeout=600)
    container = output / "container"
    container.mkdir(mode=0o700)
    command("expand-raw-package", ["/usr/bin/xar", "-xf", raw_pkg, "-C", container], timeout=300)
    raw_pkg.unlink()
    require({path.name for path in container.iterdir()} == {"PackageInfo", "Scripts"}, "unexpected_package_container")
    info_path = container / "PackageInfo"
    info = info_path.read_bytes()
    require(release.component_id.encode() in info and info.count(b'timeout="600"') == 1
        and info.count(b'postinstall-action="none"') == 1, "package_info_contract_mismatch")
    info_path.write_bytes(info.replace(b'timeout="600"', b'timeout="1800"').replace(
        b'postinstall-action="none"', b'postinstall-action="restart"'))
    package = output / (release.package_stem + ".pkg")
    command("assemble-package", ["/usr/bin/xar", "--compression=none", "-cf", package,
        "PackageInfo", "Scripts"], cwd=container, timeout=600)
    signed = output / (release.package_stem + "-signed.pkg")
    command("sign-package", ["/usr/bin/productsign", "--sign", args.installer_identity, package, signed], timeout=300)
    package.unlink()
    if release.number in LOCAL_SIGNIN_RELEASES:
        verify_installer_publisher(command("preflight-signature",
            ["/usr/sbin/pkgutil", "--check-signature", signed], timeout=60))
        # Check all the resources before sending a byte to the notary service.
        preflight = output / "preflight"
        command("preflight-expand", ["/usr/sbin/pkgutil", "--expand-full", signed, preflight], timeout=600)
        require((preflight / "PackageInfo").read_bytes() == info_path.read_bytes()
                and public_payload_inventory(preflight / "Scripts") == public_payload_inventory(scripts),
                "installer_resources_changed")
    notary_raw = command("notarize", ["/usr/bin/xcrun", "notarytool", "submit", signed,
        "--keychain-profile", args.notary_profile, "--wait", "--output-format", "json"], timeout=3600)
    notarization = json.loads(notary_raw)
    require(notarization.get("status") == "Accepted", "notary_acceptance_missing")
    command("staple", ["/usr/bin/xcrun", "stapler", "staple", "-v", signed], timeout=300)
    signed_digest = verify_notarized_installer(command, signed, release)
    independent = output / "independent"
    command("independent-expand", ["/usr/sbin/pkgutil", "--expand-full", signed, independent], timeout=600)
    require((independent / "PackageInfo").read_bytes() == info_path.read_bytes(), "signed_package_info_changed")
    independent_scripts = independent / "Scripts"
    if release.number in LOCAL_SIGNIN_RELEASES:
        require(public_payload_inventory(independent_scripts) == public_payload_inventory(preflight / "Scripts"),
                "notarized_resources_changed")
    resource_names = expanded_script_resource_names(independent_scripts)
    require(resource_names == RESOURCE_NAMES, "signed_package_resource_inventory_mismatch")
    packaged_target = independent_scripts / "TargetImage"
    require(packaged_target.is_dir() and not packaged_target.is_symlink(), "signed_target_image_missing")
    packaged_support = packaged_target / SUPPORT_RELATIVE
    require(public_payload_inventory(packaged_support) == updater_payload_inventory,
        "signed_target_image_inventory_mismatch")
    command("independent-owner-signature", ["/usr/bin/codesign", "--verify", "--strict", "--verbose=2",
        packaged_support / "owner.app"], timeout=120)
    require(file_digest(signed) == signed_digest, "signed_package_changed")
    published = None
    if args.publish_to is not None:
        published = publish_package(signed, args.publish_to, signed_digest)
        require(verify_notarized_installer(command, published, release, published=True) == signed_digest,
                "published_package_changed")
    report = {"schema": 1, "status": "BUILT_NOT_INSTALLED", "package": str(signed),
        "package_sha256": signed_digest, "package_bytes": signed.stat().st_size,
        "published_package": str(published) if published is not None else None,
        "published_package_sha256": signed_digest if published is not None else None,
        "notarization": "Accepted", "stapled": True, "gatekeeper": "accepted",
        "helper_sha256": file_digest(helper), "helper_signature": "Developer ID Application verified",
        "installer_signature": "Developer ID Installer verified",
        "target_image_manifest_sha256": release.after,
        "target_source_commit": release.target_source,
        "target_image_builder_commit": release.image_builder,
        "target_image_qualification": str(args.target_qualification),
        "target_image_qualification_sha256": digest(target_qualification_raw),
        "plan_sha256": release.plan, "before_manifest_sha256": release.before,
        "after_manifest_sha256": release.after, "sparse_nodes": sparse_nodes, "sparse_file_bytes": sparse_bytes,
        "owner_bundle_nodes": owner_bundle_nodes, "owner_bundle_signature": "Developer ID Application verified",
        "packaged_target_image_nodes": len(updater_payload_inventory),
        "plan_unit_count": len(source_plan["units"]),
        "planned_changed_node_count": len(source_plan["changed"]),
        "package_resource_count": len(RESOURCE_NAMES),
        "ordinary_user_refusal": True, "installer_executed": False, "installed": False,
        "source_revision": args.source, "shared_qa": str(args.shared_qa), "runtime_qa": str(args.runtime_qa),
        "direct_qa": str(args.direct_qa), "notary_status": "Accepted", "notary_id": notarization.get("id"),
        "production_ready": False, 'compiled_run': getattr(args, 'compiled_run', None)}
    (output / "review.json").write_bytes(encoded(report))
    print(json.dumps({key: report[key] for key in ["status", "package", "package_sha256", "package_bytes",
        "notarization", "stapled", "gatekeeper", "installed", "production_ready"]}, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', choices=tuple(RELEASES), default='120')
    parser.add_argument("--source", required=True)
    parser.add_argument('--compiled-run', type=int,
        help='Successful exact-commit release native workflow; signing still occurs only on this Mac')
    parser.add_argument("--target-image", required=True, type=Path)
    parser.add_argument("--target-manifest", required=True, type=Path)
    parser.add_argument("--target-qualification", required=True, type=Path)
    parser.add_argument("--base-manifest", required=True, type=Path)
    parser.add_argument("--base-identity", required=True, type=Path)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--shared-qa", required=True, type=Path)
    parser.add_argument("--runtime-qa", required=True, type=Path)
    parser.add_argument("--direct-qa", required=True, type=Path)
    parser.add_argument("--application-identity", default=APPLICATION_IDENTITY)
    parser.add_argument("--installer-identity", default=INSTALLER_IDENTITY)
    parser.add_argument("--notary-profile", default=NOTARY_PROFILE)
    parser.add_argument("--publish-to", type=Path,
        help="Atomically copy the fully qualified package to a persistent path, rechecking signature, notarization and Gatekeeper there")
    parser.add_argument("--output", required=True, type=Path)
    build(parser.parse_args())

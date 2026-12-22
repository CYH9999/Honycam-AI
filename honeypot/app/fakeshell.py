"""Fake BusyBox shell of an IP camera.

NOTHING here is executed on a real system: every command is parsed as text and
answered from an in-memory fake filesystem. Each session gets its own copy, so
files the attacker "creates" stay for that session only (consistent replies).

Day 3: commands this file does not know will be passed to the AI Shell; this
static shell then stays as the automatic fallback.
"""
import copy
import posixpath
import random
import re
import shlex
import time

from . import config

H = config.DEVICE_HOSTNAME

BOOT_TIME = time.time() - random.randint(9, 40) * 86400 - random.randint(0, 86400)

_BASE_FS = {
    "/": None, "/bin": None, "/sbin": None, "/etc": None, "/dev": None,
    "/proc": None, "/tmp": None, "/var": None, "/var/run": None, "/var/log": None,
    "/usr": None, "/usr/bin": None, "/lib": None, "/root": None, "/home": None,
    "/mnt": None, "/mnt/mtd": None, "/mnt/mtd/Config": None, "/app": None,
    "/app/bin": None, "/app/www": None,
    "/etc/hostname": f"{H}\n",
    "/etc/issue": f"{config.DEVICE_MODEL} {config.DEVICE_FIRMWARE}\n",
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/sh\n"
        "admin:x:1000:1000:admin:/home:/bin/sh\n"
        "daemon:x:1:1:daemon:/usr/sbin:/bin/false\n"
        "nobody:x:65534:65534:nobody:/nonexistent:/bin/false\n"
    ),
    "/etc/shadow": (
        "root:$1$vG7k2$QpL0aZx9mWc3Rt5Yb1Ne7/:18797:0:99999:7:::\n"
        "admin:$1$Hk3p9$Zr8tYu2Wq6Ls0Mn4Bv7Cx.:18797:0:99999:7:::\n"
    ),
    "/etc/resolv.conf": "nameserver 192.168.1.1\n",
    "/etc/inittab": "::sysinit:/etc/init.d/rcS\n::respawn:/sbin/getty -L ttyS0 115200 vt100\n",
    "/proc/version": "Linux version 3.10.103 (build@vg-sdk) (gcc version 4.9.4 (Buildroot 2016.11)) #1 SMP PREEMPT Sun Jun 11 10:21:44 CST 2023\n",
    "/proc/cpuinfo": (
        "processor\t: 0\nmodel name\t: ARMv7 Processor rev 5 (v7l)\nBogoMIPS\t: 1196.85\n"
        "Features\t: half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt\n"
        "CPU implementer\t: 0x41\nCPU architecture: 7\nCPU variant\t: 0x0\nCPU part\t: 0xc07\n"
        "CPU revision\t: 5\n\nHardware\t: VG-H200 SoC\nRevision\t: 0000\nSerial\t\t: 0000000000000000\n"
    ),
    "/proc/meminfo": (
        "MemTotal:          59124 kB\nMemFree:           11876 kB\nBuffers:            1932 kB\n"
        "Cached:            18440 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n"
    ),
    "/proc/mounts": (
        "rootfs / rootfs rw 0 0\n/dev/root / squashfs ro,relatime 0 0\nproc /proc proc rw,relatime 0 0\n"
        "tmpfs /tmp tmpfs rw,relatime 0 0\n/dev/mtdblock4 /mnt/mtd jffs2 rw,relatime 0 0\n"
    ),
    "/mnt/mtd/Config/network.conf": (
        "IPADDR=192.168.1.64\nNETMASK=255.255.255.0\nGATEWAY=192.168.1.1\nDHCP=0\nHTTP_PORT=80\nRTSP_PORT=554\n"
    ),
    "/mnt/mtd/Config/users.conf": "admin:admin:0\n",
    "/mnt/mtd/Config/rtsp.conf": "STREAM_MAIN=/live/ch0\nSTREAM_SUB=/live/ch1\nAUTH=basic\n",
    "/mnt/mtd/Config/cloud.conf": (
        f"CLOUD_ENABLE=1\nCLOUD_URL=/cloud\nCLOUD_USER={config.CLOUD_USER}\nCLOUD_PASS={config.CLOUD_PASS}\n"
    ),
    "/app/bin/ipcam": "\x7fELF\x01\x01\x01" + "\x00" * 9 + "(binary)\n",
    "/app/bin/onvif_srv": "\x7fELF\x01\x01\x01" + "\x00" * 9 + "(binary)\n",
    "/app/www/index.html": "<html><head><title>Network Camera</title></head></html>\n",
    "/var/log/messages": (
        "Jun 11 10:22:01 VG-H200 syslog.info syslogd started: BusyBox v1.24.1\n"
        "Jun 11 10:22:03 VG-H200 user.notice ipcam: sensor init ok\n"
        "Jun 11 10:22:05 VG-H200 user.notice ipcam: rtsp server listening on 554\n"
    ),
}

BIN = ["busybox", "sh", "ash", "ls", "cat", "echo", "cd", "pwd", "ps", "kill", "mount",
       "ifconfig", "route", "ping", "wget", "tftp", "ftpget", "chmod", "rm", "mkdir", "touch",
       "cp", "mv", "uname", "hostname", "free", "df", "uptime", "date", "reboot", "id",
       "whoami", "netstat", "top", "grep", "head", "tail", "wc", "dd", "sleep", "telnetd",
       "vi", "which", "env", "export", "history", "nproc", "ln", "sed", "awk", "tar"]

PROCS = [
    (1, "root", "init"), (2, "root", "[kthreadd]"), (3, "root", "[ksoftirqd/0]"),
    (48, "root", "syslogd -n"), (61, "root", "/app/bin/ipcam -c /mnt/mtd/Config"),
    (77, "root", "/app/bin/onvif_srv"), (90, "root", "telnetd -p 23"),
    (93, "root", "dropbear -p 22"), (104, "root", "httpd -p 80 -h /app/www"),
]


class FakeShell:
    def __init__(self, username: str):
        self.user = "root"  # camera firmware drops everyone into a root shell
        self.login_user = username
        self.fs = copy.deepcopy(_BASE_FS)
        self.cwd = "/root"
        self.history: list[str] = []
        self.env = {"PATH": "/bin:/sbin:/usr/bin:/app/bin", "HOME": "/root", "SHELL": "/bin/sh",
                    "USER": "root", "HOSTNAME": H}
        self.closed = False
        self.unknown_hit = False
        self.downloads: list[str] = []

    # ------------------------------------------------------------------ helpers
    @property
    def prompt(self) -> str:
        d = "~" if self.cwd == "/root" else self.cwd
        return f"[root@{H} {d}]# "

    def _abs(self, p: str) -> str:
        if p in ("~", ""):
            return "/root"
        if p.startswith("~/"):
            p = "/root" + p[1:]
        return posixpath.normpath(posixpath.join(self.cwd, p))

    def _is_dir(self, p): return p in self.fs and self.fs[p] is None
    def _is_file(self, p): return p in self.fs and self.fs[p] is not None

    def _children(self, d):
        d = d.rstrip("/") or "/"
        out = []
        for p in self.fs:
            if p != d and posixpath.dirname(p) == d:
                out.append(posixpath.basename(p))
        if d == "/bin":
            out += BIN
        return sorted(set(out))

    # ------------------------------------------------------------------ main entry
    def run(self, line: str) -> str:
        """Return the text output for one input line (may contain ; && || |)."""
        line = line.strip()
        self.unknown_hit = False
        if not line:
            return ""
        self.history.append(line)
        outputs = []
        for part in re.split(r"\s*(?:;|&&|\|\|)\s*", line):
            if not part or self.closed:
                continue
            outputs.append(self._pipeline(part))
        return "".join(o for o in outputs if o)

    def _pipeline(self, part: str) -> str:
        stages = [s.strip() for s in part.split("|")]
        out = self._one(stages[0])
        for st in stages[1:]:
            out = self._filter(st, out)
        return out

    def _filter(self, stage: str, text: str) -> str:
        try:
            args = shlex.split(stage)
        except ValueError:
            return text
        if not args:
            return text
        cmd, rest = args[0], args[1:]
        lines = text.splitlines(keepends=True)
        if cmd == "grep" and rest:
            pat = [a for a in rest if not a.startswith("-")]
            pat = pat[0] if pat else ""
            inv = "-v" in rest
            return "".join(l for l in lines if (pat in l) != inv)
        if cmd in ("head", "tail"):
            n = 10
            for i, a in enumerate(rest):
                if a == "-n" and i + 1 < len(rest) and rest[i + 1].isdigit():
                    n = int(rest[i + 1])
                elif a.startswith("-") and a[1:].isdigit():
                    n = int(a[1:])
            return "".join(lines[:n] if cmd == "head" else lines[-n:])
        if cmd == "wc":
            if "-l" in rest:
                return f"{len(lines)}\n"
            return f"{len(lines):>7} {len(text.split()):>7} {len(text):>7}\n"
        return text  # other filters: pass through

    def _one(self, cmdline: str) -> str:
        redirect = None
        cmdline = re.sub(r"\s*\d>&\d", "", cmdline)          # 2>&1
        cmdline = re.sub(r"\s*\d>>?\s*\S+", "", cmdline)      # 2>/dev/null
        m = re.match(r"^(.*?)\s*(>>?)\s*(\S+)\s*$", cmdline)
        if m:
            cmdline, redirect = m.group(1), (m.group(2), m.group(3))
        try:
            args = shlex.split(cmdline)
        except ValueError:
            return "sh: syntax error: unterminated quoted string\n"
        if not args:
            return ""
        # strip "busybox" prefix: busybox wget ... == wget ...
        if args[0] in ("busybox", "/bin/busybox") and len(args) > 1:
            if args[1] not in BIN:
                return f"{args[1]}: applet not found\n"
            args = args[1:]
        cmd = posixpath.basename(args[0]) if args[0].startswith("/") else args[0]
        out = self._dispatch(cmd, args)
        if redirect is not None:
            path = self._abs(redirect[1])
            if path.startswith("/dev/"):
                return ""
            if self._is_dir(path):
                return f"sh: can't create {redirect[1]}: Is a directory\n"
            if redirect[0] == ">>" and self._is_file(path):
                self.fs[path] += out
            else:
                self.fs[path] = out
            return ""
        return out

    # ------------------------------------------------------------------ commands
    def _dispatch(self, cmd: str, a: list[str]) -> str:
        f = getattr(self, "c_" + cmd.replace("-", "_").replace(".", "_"), None)
        if f:
            return f(a)
        if cmd.startswith("./") or cmd.startswith("/"):
            p = self._abs(a[0])
            if self._is_file(p):
                return f"sh: {a[0]}: Permission denied\n"
            return f"sh: {a[0]}: not found\n"
        return self.unknown(cmd, a)

    def unknown(self, cmd, a) -> str:
        self.unknown_hit = True   # Session asks the AI Shell for this line (Day 3)
        return f"sh: {cmd}: not found\n"

    def file_list(self, limit=80) -> list[str]:
        """Paths that exist in this session (sent to the AI so its answers stay consistent)."""
        return sorted(p + ("/" if v is None else "") for p, v in self.fs.items())[:limit]

    # silent "shell escape" commands used by IoT bots (Mirai family)
    def c_enable(self, a): return ""
    def c_system(self, a): return ""
    def c_shell(self, a): return ""
    def c_sh(self, a): return ""
    def c_ash(self, a): return ""
    def c_linuxshell(self, a): return ""
    def c_clear(self, a): return "\x1b[H\x1b[2J"
    def c_sleep(self, a): return ""
    def c_true(self, a): return ""
    def c_export(self, a):
        for kv in a[1:]:
            if "=" in kv:
                k, v = kv.split("=", 1)
                self.env[k] = v
        return ""

    def c_exit(self, a):
        self.closed = True
        return ""
    c_logout = c_exit
    c_quit = c_exit

    def c_busybox(self, a):
        return ("BusyBox v1.24.1 (2023-06-11 10:15:32 CST) multi-call binary.\n\n"
                "Usage: busybox [function [arguments]...]\n\nCurrently defined functions:\n\t"
                + ", ".join(sorted(BIN)) + "\n")

    def c_help(self, a):
        return "Built-in commands:\n------------------\n\t. : [ [[ alias bg break cd chdir command continue echo eval exec exit export false fg hash help history jobs kill let local printf pwd read readonly return set shift source test times trap true type ulimit umask unalias unset wait\n"

    def c_whoami(self, a): return "root\n"
    def c_id(self, a): return "uid=0(root) gid=0(root)\n"
    def c_hostname(self, a): return f"{H}\n"
    def c_pwd(self, a): return self.cwd + "\n"
    def c_nproc(self, a): return "1\n"
    def c_history(self, a):
        return "".join(f"{i + 1:>5}  {h}\n" for i, h in enumerate(self.history))
    def c_env(self, a): return "".join(f"{k}={v}\n" for k, v in self.env.items())
    c_printenv = c_env

    def c_uname(self, a):
        if "-a" in a:
            return f"Linux {H} 3.10.103 #1 SMP PREEMPT Sun Jun 11 10:21:44 CST 2023 armv7l GNU/Linux\n"
        if "-m" in a: return "armv7l\n"
        if "-r" in a: return "3.10.103\n"
        if "-n" in a: return f"{H}\n"
        return "Linux\n"

    def c_date(self, a): return time.strftime("%a %b %d %H:%M:%S UTC %Y\n", time.gmtime())

    def c_uptime(self, a):
        up = int(time.time() - BOOT_TIME)
        d, r = divmod(up, 86400)
        h, r = divmod(r, 3600)
        return time.strftime(" %H:%M:%S", time.gmtime()) + f" up {d} days, {h}:{r // 60:02d},  load average: 0.31, 0.27, 0.22\n"

    def c_free(self, a):
        return ("             total       used       free     shared    buffers\n"
                "Mem:         59124      47248      11876          0       1932\n"
                "-/+ buffers:            45316      13808\nSwap:            0          0          0\n")

    def c_df(self, a):
        return ("Filesystem           1K-blocks      Used Available Use% Mounted on\n"
                "/dev/root                 6144      6144         0 100% /\n"
                "tmpfs                    29560        84     29476   0% /tmp\n"
                "/dev/mtdblock4            1536       412      1124  27% /mnt/mtd\n")

    def c_mount(self, a): return self.fs["/proc/mounts"]

    def c_ps(self, a):
        out = "  PID USER       VSZ STAT COMMAND\n"
        for pid, u, c in PROCS:
            out += f"{pid:>5} {u:<8} {random.randint(900, 9000):>5} S    {c}\n"
        return out
    def c_top(self, a): return "Mem: 47248K used, 11876K free\nCPU:   3% usr   2% sys   0% nic  94% idle\n" + self.c_ps(a)

    def c_ifconfig(self, a):
        return (f"eth0      Link encap:Ethernet  HWaddr {config.DEVICE_MAC.upper()}\n"
                "          inet addr:192.168.1.64  Bcast:192.168.1.255  Mask:255.255.255.0\n"
                "          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1\n\n"
                "lo        Link encap:Local Loopback\n          inet addr:127.0.0.1  Mask:255.0.0.0\n")

    def c_ip(self, a):
        return ("1: lo: <LOOPBACK,UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n"
                f"2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500\n    link/ether {config.DEVICE_MAC}\n"
                "    inet 192.168.1.64/24 brd 192.168.1.255 scope global eth0\n")

    def c_netstat(self, a):
        return ("Active Internet connections (only servers)\nProto Recv-Q Send-Q Local Address  Foreign Address  State\n"
                "tcp        0      0 0.0.0.0:80     0.0.0.0:*        LISTEN\n"
                "tcp        0      0 0.0.0.0:554    0.0.0.0:*        LISTEN\n"
                "tcp        0      0 0.0.0.0:23     0.0.0.0:*        LISTEN\n"
                "tcp        0      0 0.0.0.0:22     0.0.0.0:*        LISTEN\n")

    def c_cd(self, a):
        p = self._abs(a[1] if len(a) > 1 else "~")
        if self._is_dir(p):
            self.cwd = p
            return ""
        if self._is_file(p):
            return f"sh: cd: can't cd to {a[1]}: Not a directory\n"
        return f"sh: cd: can't cd to {a[1]}: No such file or directory\n"

    def c_ls(self, a):
        opts = "".join(x[1:] for x in a[1:] if x.startswith("-"))
        paths = [x for x in a[1:] if not x.startswith("-")] or ["."]
        out = []
        for raw in paths:
            p = self._abs(raw)
            if self._is_file(p):
                names = [raw]
            elif self._is_dir(p):
                names = self._children(p)
                if "a" in opts:
                    names = [".", ".."] + names
            else:
                out.append(f"ls: {raw}: No such file or directory\n")
                continue
            if "l" in opts:
                for n in names:
                    full = posixpath.join(p, n) if self._is_dir(p) else p
                    isdir = self._is_dir(full) or n in (".", "..")
                    size = 0 if isdir else len(self.fs.get(full) or "x" * 104000)
                    perm = "drwxr-xr-x" if isdir else ("-rwxr-xr-x" if "/bin" in full else "-rw-r--r--")
                    out.append(f"{perm}    2 root     root     {size:>8} Jun 11  2023 {n}\n")
            else:
                out.append("  ".join(names) + ("\n" if names else ""))
        return "".join(out)

    def c_cat(self, a):
        out = []
        for raw in [x for x in a[1:] if not x.startswith("-")]:
            p = self._abs(raw)
            if self._is_file(p):
                out.append(self.fs[p])
            elif self._is_dir(p):
                out.append(f"cat: read error: Is a directory\n")
            else:
                out.append(f"cat: can't open '{raw}': No such file or directory\n")
        return "".join(out)

    c_more = c_less = c_strings = c_cat

    def c_echo(self, a):
        args = a[1:]
        newline = True
        if args and args[0] == "-n":
            newline, args = False, args[1:]
        if args and args[0] == "-e":
            args = args[1:]
            txt = " ".join(args)
            try:
                txt = txt.encode("latin-1", "ignore").decode("unicode_escape")
            except Exception:
                pass
        else:
            txt = " ".join(args)
        for k, v in self.env.items():
            txt = txt.replace("$" + k, v)
        return txt + ("\n" if newline else "")

    def c_touch(self, a):
        for raw in a[1:]:
            p = self._abs(raw)
            if not self._is_dir(posixpath.dirname(p)):
                return f"touch: {raw}: No such file or directory\n"
            self.fs.setdefault(p, "")
        return ""

    def c_mkdir(self, a):
        for raw in [x for x in a[1:] if not x.startswith("-")]:
            p = self._abs(raw)
            if p in self.fs:
                if "-p" not in a:
                    return f"mkdir: can't create directory '{raw}': File exists\n"
                continue
            self.fs[p] = None
        return ""

    def c_rm(self, a):
        for raw in [x for x in a[1:] if not x.startswith("-")]:
            p = self._abs(raw)
            if p in self.fs and p.startswith(("/tmp", "/var/run", "/root", "/mnt/mtd")):
                for k in [k for k in self.fs if k == p or k.startswith(p + "/")]:
                    del self.fs[k]
            elif p in self.fs:
                return f"rm: can't remove '{raw}': Read-only file system\n"
            elif "-f" not in "".join(a):
                return f"rm: can't remove '{raw}': No such file or directory\n"
        return ""

    def c_cp(self, a):
        args = [x for x in a[1:] if not x.startswith("-")]
        if len(args) < 2:
            return "BusyBox v1.24.1 multi-call binary.\n\nUsage: cp [OPTIONS] SOURCE... DEST\n"
        src, dst = self._abs(args[0]), self._abs(args[1])
        if not self._is_file(src):
            return f"cp: can't stat '{args[0]}': No such file or directory\n"
        if self._is_dir(dst):
            dst = posixpath.join(dst, posixpath.basename(src))
        self.fs[dst] = self.fs[src]
        return ""

    def c_mv(self, a):
        out = self.c_cp(a)
        if not out:
            args = [x for x in a[1:] if not x.startswith("-")]
            self.fs.pop(self._abs(args[0]), None)
        return out

    def c_chmod(self, a):
        for raw in a[2:]:
            if self._abs(raw) not in self.fs:
                return f"chmod: {raw}: No such file or directory\n"
        return ""

    def c_kill(self, a): return ""
    c_killall = c_kill
    c_pkill = c_kill

    def c_which(self, a):
        return "".join(f"/bin/{x}\n" for x in a[1:] if x in BIN)

    def c_reboot(self, a):
        self.closed = True
        return "\nThe system is going down NOW!\nSent SIGTERM to all processes\n"
    c_poweroff = c_reboot

    def c_ping(self, a):
        host = a[-1] if len(a) > 1 else ""
        return f"PING {host} ({host}): 56 data bytes\n\n--- {host} ping statistics ---\n3 packets transmitted, 0 packets received, 100% packet loss\n"

    # downloaders: log the URL, never fetch anything
    def _download(self, a, tool):
        url = next((x for x in a[1:] if "://" in x or re.match(r"^\d+\.\d+\.\d+\.\d+", x)), "")
        self.downloads.append(" ".join(a))
        host = re.sub(r"^\w+://", "", url).split("/")[0].split(":")[0] or "host"
        if tool == "wget":
            return f"Connecting to {host} ({host}:80)\nwget: can't connect to remote host ({host}): Network is unreachable\n"
        if tool == "curl":
            return f"curl: (7) Failed to connect to {host} port 80: Network is unreachable\n"
        return f"{tool}: can't connect to remote host: Network is unreachable\n"

    def c_wget(self, a): return self._download(a, "wget")
    def c_curl(self, a): return self._download(a, "curl")
    def c_tftp(self, a): return self._download(a, "tftp")
    def c_ftpget(self, a): return self._download(a, "ftpget")

    def c_dd(self, a): return "0+0 records in\n0+0 records out\n"
    def c_grep(self, a):
        files = [x for x in a[2:] if not x.startswith("-")]
        return self._filter(" ".join(shlex.quote(x) for x in a[:2]), self.c_cat(["cat"] + files)) if files else ""
    def c_head(self, a): return self._filter("head", self.c_cat(a))
    def c_tail(self, a): return self._filter("tail", self.c_cat(a))

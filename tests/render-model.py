#!/usr/bin/env python3
"""Run a guest under elfuse with a modelled renderer behind the render node.

Usage: RENDER_MODEL_BIN=build/elfuse tests/render-model.py [MODE] ARGS...

Takes elfuse's place on a command line: starts a vtest server (virglrenderer
vtest/vtest_protocol.h, version 4) on a private socket, runs RENDER_MODEL_BIN
with ARGS and ELFUSE_RENDER_SOCKET set, and exits with its status. A request
that breaks the protocol is printed and turns a success into exit status 1.
MODE changes the server: --old speaks protocol version 2, --deaf refuses every
connection, --single serves one client at a time and dies when it writes to one
that has gone, as the real server does without --multi-clients, and --virgl also
offers virgl, whose context needs no CONTEXT_INIT.

The model has no GPU. Its command stream is a list of these word sequences, so
that a test can see which bytes arrived and when a ring finished them:

  1, res, offset, count, value   store value in count words of a resource
  2, ms                          finish this ring no earlier than ms from now;
                                 a submit that names no ring is finished at once
  3, res, offset                 store the number of live resources
  4, ms                          answer nothing on this connection for ms
  5, res, offset                 store the number of surplus descriptors, of any
                                 connection, that the other side still holds
  6, res, offset                 store how many requests, of any connection,
                                 were left without an answer
  7, res, offset                 store how many blobs with id 0x7a are live, of
                                 any connection

Blob id 0xbad is refused the way the real server refuses one: it hangs up. Blob
id 0x5a gets half the memory it asked for, 0x0d a read-only descriptor, and 0x2d
a surplus descriptor next to its own. 0x1d gets one with the words of the reply,
where none belongs, and 0x3d gets one with no byte at all, and then it hangs up.
0x57 is never answered, and after 0x51 each byte of a capset takes 50 ms. 0x99
is answered 500 ms after the model stopped elfuse for 5.5 s. After 0x9a the next
connection gets its first answer 1 s late. 0x9b is answered after 4 s, and then
nothing more is read for 1.5 s. The memory of 0x9c is twice as large as asked.
After the answer to 0x9d nothing more is read for 1.5 s. The memory of 0x9f is a
regular file.

A fence is a FIFO open for reading and writing, as the real server's is on
macOS, so one that is pending when its connection ends never turns readable.

The socket's path is relative, so a test can see a guest chdir break it.
"""

import _posixshmem
import array
import mmap
import os
import resource
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

RESOURCE_UNREF = 3
CREATE_RENDERER = 8
PROTOCOL_VERSION = 11
GET_PARAM = 15
GET_CAPSET = 16
CONTEXT_INIT = 17
CREATE_BLOB = 18
SYNC_CREATE = 19
SYNC_WAIT = 23
SUBMIT_CMD2 = 24

CAPSET_VIRGL = 1
CAPSET_VENUS = 4
CAPSET = struct.pack("<40I", *range(1, 41))
REFUSED_BLOB = 0xBAD
SHORT_BLOB = 0x5A
STALLED_BLOB = 0x57
READ_ONLY_BLOB = 0x0D
TWO_FD_BLOB = 0x2D
EARLY_FD_BLOB = 0x1D
EMPTY_FD_BLOB = 0x3D
SLOW_BLOB = 0x51
STOPPED_BLOB = 0x99
LATE_OPEN_BLOB = 0x9A
LATE_READ_BLOB = 0x9B
LARGE_BLOB = 0x9C
UNREAD_BLOB = 0x9D
FILE_BLOB = 0x9F
COUNTED_BLOB = 0x7A

MODES = ("--old", "--deaf", "--single", "--virgl")

mode = None
run_dir = None
guest = None
late_opens = threading.Semaphore(0)
violations = []
unanswered = []
surplus = []
clients = []


class Client:
    def __init__(self, sock, number):
        self.sock = sock
        self.number = number
        self.lock = threading.Lock()  # syncs and waits, against the timers
        self.resources = {}
        self.counted = set()
        self.next_id = 1
        self.syncs = {}
        self.waits = []
        self.busy_until = {}
        self.named = False
        self.context = mode == "--virgl"
        self.slow = False
        self.gone = False

    def read(self, size):
        data = b""
        while len(data) < size:
            part = self.sock.recv(size - len(data))
            if not part:
                raise EOFError
            data += part
        return data

    def words(self, count):
        return struct.unpack("<%dI" % count, self.read(4 * count))

    def reply(self, cmd, *words, fds=()):
        data = struct.pack("<%dI" % (2 + len(words)), len(words), cmd, *words)
        if fds:
            self.send_fd(*fds, data=data)
        elif self.slow and cmd == GET_CAPSET:
            for i in range(len(data)):
                self.sock.sendall(data[i : i + 1])
                time.sleep(0.05)
        else:
            self.sock.sendall(data)

    def send_fd(self, *fds, data=b"\0"):
        rights = array.array("i", fds).tobytes()
        self.sock.sendmsg([data], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)])

    def expect(self, ok, what):
        if not ok:
            raise ValueError(what)

    def create_blob(self, mem, flags, size_lo, size_hi, id_lo, id_hi):
        size = size_lo | size_hi << 32
        self.expect(1 <= mem <= 3 and flags <= 7, "blob type or flags")
        self.expect(size and size % mmap.PAGESIZE == 0, "blob size")
        blob_id = id_lo | id_hi << 32
        if blob_id == REFUSED_BLOB:
            raise EOFError
        if blob_id == STALLED_BLOB:
            unanswered.append(self.number)
            self.read(1)  # returns when the client hangs up
        if blob_id == LATE_OPEN_BLOB:
            late_opens.release()
        if blob_id == LATE_READ_BLOB:
            time.sleep(4)
        if blob_id == STOPPED_BLOB:
            guest.send_signal(signal.SIGSTOP)
            time.sleep(5.5)
            guest.send_signal(signal.SIGCONT)
            time.sleep(0.5)
        if blob_id == SHORT_BLOB:
            size //= 2
        if blob_id == LARGE_BLOB:
            size *= 2
        name = "/elfuse-model-%d-%d-%d" % (os.getpid(), self.number, self.next_id)
        if blob_id == FILE_BLOB:
            fd = os.open(os.path.join(run_dir, "blob"), os.O_RDWR | os.O_CREAT, 0o600)
        else:
            fd = _posixshmem.shm_open(
                name, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600
            )
        os.ftruncate(fd, size)
        self.resources[self.next_id] = mmap.mmap(fd, size)
        if blob_id == COUNTED_BLOB:
            self.counted.add(self.next_id)
        if blob_id == READ_ONLY_BLOB:
            os.close(fd)
            fd = _posixshmem.shm_open(name, os.O_RDONLY, 0o600)
        if blob_id != FILE_BLOB:
            _posixshmem.shm_unlink(name)
        extra = []
        if blob_id in (TWO_FD_BLOB, EARLY_FD_BLOB, EMPTY_FD_BLOB):
            read_end, write_end = os.pipe()
            extra = [read_end]
            surplus.append(write_end)
        if blob_id == EMPTY_FD_BLOB:
            self.send_fd(*extra, data=b"")
            os.close(extra[0])
            os.close(fd)
            raise EOFError
        early = extra if blob_id == EARLY_FD_BLOB else []
        self.reply(CREATE_BLOB, self.next_id, fds=early)
        self.send_fd(fd, *(extra if blob_id == TWO_FD_BLOB else []))
        for sent in [fd] + extra:
            os.close(sent)
        if blob_id in (LATE_READ_BLOB, UNREAD_BLOB):
            time.sleep(1.5)
        if blob_id == SLOW_BLOB:
            self.slow = True
            unanswered.append(self.number)
        self.next_id += 1

    def store(self, res, offset, count, value):
        self.expect(res in self.resources, "store to resource %d" % res)
        self.resources[res][offset : offset + 4 * count] = (
            struct.pack("<I", value) * count
        )

    def surplus_held(self):
        held = 0
        for write_end in surplus:
            try:
                os.write(write_end, b"\0")
                held += 1
            except BrokenPipeError:
                pass
        return held

    def execute(self, ring, cmds):
        at = 0
        while at < len(cmds):
            op = cmds[at]
            if op == 1:
                self.store(*cmds[at + 1 : at + 5])
                at += 5
            elif op == 2:
                self.busy_until[ring] = time.monotonic() + cmds[at + 1] / 1000
                at += 2
            elif op == 3:
                self.store(cmds[at + 1], cmds[at + 2], 1, len(self.resources))
                at += 3
            elif op == 4:
                time.sleep(cmds[at + 1] / 1000)
                at += 2
            elif op == 5:
                self.store(cmds[at + 1], cmds[at + 2], 1, self.surplus_held())
                at += 3
            elif op == 6:
                self.store(cmds[at + 1], cmds[at + 2], 1, len(unanswered))
                at += 3
            elif op == 7:
                live = sum(len(client.counted) for client in list(clients))
                self.store(cmds[at + 1], cmds[at + 2], 1, live)
                at += 3
            else:
                raise ValueError("command %#x" % op)

    def finish(self, fence):
        os.write(fence, b"\0")
        os.close(fence)

    def signal(self, sync, value):
        with self.lock:
            if self.gone:
                return
            self.syncs[sync] = max(self.syncs[sync], value)
            for wait in [w for w in self.waits if self.reached(w[0])]:
                self.finish(wait[1])
                self.waits.remove(wait)

    def reached(self, points):
        return all(self.syncs[sync] >= value for sync, value in points)

    def submit(self, words):
        self.expect(words[0] == 1, "batch count")
        flags, cmd_at, cmd_len, sync_at, nsync, ring, nin, nout = words[1:9]
        self.expect(flags <= 1 and not nin and not nout, "submit flags")
        self.expect(cmd_at + cmd_len <= len(words), "command range")
        self.expect(sync_at + 3 * nsync <= len(words), "sync range")
        ring = ring if flags else None
        self.execute(ring, words[cmd_at : cmd_at + cmd_len])
        delay = self.busy_until.get(ring, 0) - time.monotonic() if flags else 0
        for i in range(nsync):
            sync, low, high = words[sync_at + 3 * i : sync_at + 3 * i + 3]
            self.expect(sync in self.syncs, "submit names sync %d" % sync)
            if delay > 0:
                timer = threading.Timer(delay, self.signal, (sync, low | high << 32))
                timer.daemon = True
                timer.start()
            else:
                self.signal(sync, low | high << 32)

    def sync_wait(self, words):
        self.expect((len(words) - 2) % 3 == 0, "wait length")
        self.expect(words[:2] == (0, 0xFFFFFFFF), "wait flags or timeout")
        points = [
            (words[i], words[i + 1] | words[i + 2] << 32)
            for i in range(2, len(words), 3)
        ]
        self.expect(all(p[0] in self.syncs for p in points), "wait names a sync")
        path = os.path.join(run_dir, "wait-%d" % self.number)
        os.mkfifo(path)
        fence = os.open(path, os.O_RDWR | os.O_NONBLOCK)
        os.unlink(path)
        self.reply(SYNC_WAIT)
        self.send_fd(fence)
        with self.lock:
            if self.reached(points):
                self.finish(fence)
            else:
                self.waits.append((points, fence))

    def serve_one(self):
        length, cmd = self.words(2)
        if cmd == CREATE_RENDERER:  # the one length in bytes
            self.expect(self.read(length)[-1:] == b"\0", "renderer name")
            self.named = True
            return
        self.expect(self.named, "a request before CREATE_RENDERER")
        words = self.words(length)
        if cmd == PROTOCOL_VERSION:
            if late_opens.acquire(blocking=False):
                time.sleep(1)
            self.reply(cmd, min(words[0], 2 if mode == "--old" else 4))
        elif cmd == GET_PARAM:
            self.reply(cmd, 1, 64) if words[0] == 1 else self.reply(cmd, 0, 0)
        elif cmd == GET_CAPSET:
            offered = [CAPSET_VENUS] + [CAPSET_VIRGL] * (mode == "--virgl")
            if words[0] in offered and words[1] == 0:
                self.reply(cmd, 1, *struct.unpack("<40I", CAPSET))
            else:
                self.reply(cmd, 0)
        elif cmd == CONTEXT_INIT:
            self.expect(words == (CAPSET_VENUS,), "context capset")
            self.context = True
        elif cmd == CREATE_BLOB:
            self.expect(self.context, "a blob without a context")
            self.create_blob(*words)
        elif cmd == RESOURCE_UNREF:
            self.expect(words[0] in self.resources, "unref of %d" % words[0])
            del self.resources[words[0]]
            self.counted.discard(words[0])
        elif cmd == SYNC_CREATE:
            self.syncs[len(self.syncs) + 1] = words[0] | words[1] << 32
            self.reply(cmd, len(self.syncs))
        elif cmd == SUBMIT_CMD2:
            self.expect(self.context, "a submit without a context")
            self.submit(words)
        elif cmd == SYNC_WAIT:
            self.sync_wait(words)
        else:
            raise ValueError("unknown request")

    def serve(self):
        try:
            while True:
                self.serve_one()
        except (EOFError, ConnectionError, BrokenPipeError):
            pass
        except Exception as err:
            violations.append("client %d: %r" % (self.number, err))
        with self.lock:
            self.gone = True
            for _, fence in self.waits:
                os.close(fence)
            self.waits.clear()
        clients.remove(self)
        self.sock.close()


def accept_clients(listener):
    number = 0
    while True:
        sock, _ = listener.accept()
        number += 1
        client = Client(sock, number)
        clients.append(client)
        if mode == "--single":
            client.serve()
        else:
            threading.Thread(target=client.serve, daemon=True).start()


def main():
    global mode, run_dir, guest
    args = sys.argv[1:]
    if args and args[0] in MODES:
        mode = args.pop(0)
    run_dir = tempfile.mkdtemp(prefix="elfuse-render-", dir="/tmp")
    try:
        path = os.path.join(run_dir, "vtest")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(path)
        if mode == "--single":
            signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        if mode != "--deaf":
            listener.listen(1 if mode == "--single" else 16)
            threading.Thread(
                target=accept_clients, args=(listener,), daemon=True
            ).start()
        env = dict(os.environ, ELFUSE_RENDER_SOCKET=os.path.relpath(path))
        guest = subprocess.Popen(
            [os.environ["RENDER_MODEL_BIN"], *args], env=env
        )
        # A descriptor for each live blob. Not before the guest starts: elfuse
        # has to raise a low limit by itself.
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = 20000 if hard == resource.RLIM_INFINITY else min(hard, 20000)
        resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, want), hard))
        status = guest.wait()
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)
    for violation in violations:
        print("render-model: protocol violation, " + violation)
    if status < 0:
        return 128 - status
    return status or (1 if violations else 0)


if __name__ == "__main__":
    sys.exit(main())

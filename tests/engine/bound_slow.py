"""A store that takes the transport's connection and says nothing until the real store is there, then passes everything
between the two (tests/engine-render.sh, "a message is bound to its mailbox"; PRD 0093, piece 8c-31). So a delivery
begins under one revision and names its recipient under the next. It takes one connection and then listens no more.

Prints ACCEPTED when the transport has connected, and each MAIL and RCPT command as "> ..." and each line of the
store as "< ...". Standard library only."""
import socket
import sys
import threading
import time

STORE = ("127.0.0.1", 2424)


def passed(source, target, mark):
    while data := source.recv(65536):
        for line in data.split(b"\r\n"):
            if mark == "<" and line or line[:4] in (b"MAIL", b"RCPT"):
                print(mark, line.decode("ascii", "replace"), flush=True)
        target.sendall(data)
    try:
        target.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def main():
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(STORE)
    listener.listen(1)
    print("LISTENING", flush=True)
    transport, _ = listener.accept()
    listener.close()
    print("ACCEPTED", flush=True)
    for _ in range(600):
        try:
            store = socket.create_connection(STORE, timeout=1)
            break
        except OSError:
            time.sleep(0.2)
    else:
        return 1
    store.settimeout(None)
    threading.Thread(target=passed, args=(transport, store, ">"), daemon=True).start()
    passed(store, transport, "<")
    return 0


if __name__ == "__main__":
    sys.exit(main())

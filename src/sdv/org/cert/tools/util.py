from __future__ import annotations

import sys

ESC = "\x1b["
END = "m"

BOLD = "1"
RED = "38;2;255;0;0"
YELLOW = "38;2;255;191;0"
GREEN = "38;2;127;255;0"
CYAN = "38;2;0;191;255"
RESET = "0"

PATH = "38;2;95;191;255"
VALUE = "38;2;127;255;95"
VAR = "38;2;255;127;95"

def csi(*code: str) -> str:
	return ESC + ";".join(code) + END

def csi_path(path: str) -> str:
	return csi(PATH) + path + csi(RESET)
def csi_value(value: str) -> str:
	return csi(VALUE) + value + csi(RESET)
def csi_var(path: str) -> str:
	return csi(VAR) + path + csi(RESET)

def print_info(*args: object) -> None:
	print(f"{csi(GREEN,BOLD)} -info-{csi(RESET)}", *args, flush=True)
def print_warn(*args: object) -> None:
	print(f"{csi(YELLOW,BOLD)} -warn-{csi(RESET)}", *args, flush=True)
def print_note(*args: object) -> None:
	print(f"{csi(CYAN,BOLD)} -note-{csi(RESET)}", *args, flush=True)
def print_error(*args: object) -> None:
	print(f"{csi(RED,BOLD)} -error- {csi(RESET)}", *args, file=sys.stderr, flush=True)

def test() -> None:
	print_info("An info line")
	print_note("A note line")
	print_warn("A warning line")
	print_error("An error line")
	print_info(f"Copy {csi_path('/path/to/file')} to directory {csi_path('/path/to/dir')}")
	print_note(f"Some {csi_value('value')}")
	print_warn(f"a {csi_var('constant')} or {csi_var('variable')}")


if __name__ == '__main__':
	test()

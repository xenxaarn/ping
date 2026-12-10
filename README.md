# Ping

A simple ping program written in C from scratch.

## Features

- `-c <n>` — send `<n>` pings and stop
- `-w <sec>` — timeout in seconds, waiting for each reply
- `-v` — verbose output
- `-h` — show usage and exit

## Build

```bash
gcc -Wall -Wextra -o main main.c
```

## Usage

```bash
sudo ./main 1.1.1.1
sudo ./main -c 5 1.1.1.1
sudo ./main -w 2 1.1.1.1
sudo ./main -v 1.1.1.1
```

Raw sockets require root privileges.

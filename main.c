#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#define PACKET_SIZE 64
#define DEFAULT_TIMEOUT 2

static volatile sig_atomic_t stop = 0;

static void handle_sigint(int sig) {
  (void)sig;
  stop = 1;
}

static void usage(const char *prog) {
  printf("Usage: %s [-c count] [-w timeout] [-v] [-h] <host>\n", prog);
  printf("  -c <n>   Send <n> pings and stop\n");
  printf("  -w <sec> Timeout in seconds, waiting for each reply\n");
  printf("  -v       Verbose output\n");
  printf("  -h       Show usage and exit\n");
}

static int parse_positive_int(const char *value, int *out) {
  char *end = NULL;
  errno = 0;
  long parsed = strtol(value, &end, 10);
  if (errno != 0 || end == value || *end != '\0' || parsed <= 0 ||
      parsed > INT_MAX) {
    return -1;
  }
  *out = (int)parsed;
  return 0;
}

/* Returns the checksum in host byte order. */
static uint16_t checksum(const void *data, size_t len) {
  const uint8_t *bytes = data;
  uint32_t sum = 0;
  size_t i;

  for (i = 0; i + 1 < len; i += 2) {
    sum += ((uint16_t)bytes[i] << 8) | bytes[i + 1];
  }
  if (len & 1) {
    sum += (uint16_t)bytes[len - 1] << 8;
  }
  while (sum >> 16) {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  return (uint16_t)~sum;
}

static void build_packet(char *packet, size_t size, uint16_t id, int seq) {
  struct icmphdr *icmp = (struct icmphdr *)packet;
  size_t i;

  memset(packet, 0, size);
  icmp->type = ICMP_ECHO;
  icmp->code = 0;
  icmp->un.echo.id = htons(id);
  icmp->un.echo.sequence = htons((uint16_t)seq);

  for (i = sizeof(struct icmphdr); i < size; i++) {
    packet[i] = (char)i;
  }

  icmp->checksum = 0;
  icmp->checksum = htons(checksum(packet, size));
}

/*
 * Waits for an echo reply matching id/seq. Returns 1 on success, 0 on timeout
 * and -1 when interrupted or on error.
 */
static int wait_for_reply(int socket_fd, uint16_t id, int seq, int timeout_sec,
                          const struct timeval *sent, char *buffer,
                          size_t buffer_size, int *ttl, int *bytes,
                          double *rtt) {
  struct timeval deadline;
  struct timeval now;

  gettimeofday(&now, NULL);
  deadline = now;
  deadline.tv_sec += timeout_sec;

  while (!stop) {
    struct timeval remaining;
    fd_set readfds;
    int ready;
    ssize_t received;
    struct iphdr *ip;
    struct icmphdr *icmp;
    size_t header_size;

    gettimeofday(&now, NULL);
    remaining.tv_sec = deadline.tv_sec - now.tv_sec;
    remaining.tv_usec = deadline.tv_usec - now.tv_usec;
    if (remaining.tv_usec < 0) {
      remaining.tv_usec += 1000000;
      remaining.tv_sec -= 1;
    }
    if (remaining.tv_sec < 0 ||
        (remaining.tv_sec == 0 && remaining.tv_usec == 0)) {
      return 0;
    }

    FD_ZERO(&readfds);
    FD_SET(socket_fd, &readfds);
    ready = select(socket_fd + 1, &readfds, NULL, NULL, &remaining);
    if (ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      perror("select");
      return -1;
    }
    if (ready == 0) {
      return 0;
    }

    received = recvfrom(socket_fd, buffer, buffer_size, 0, NULL, NULL);
    if (received < 0) {
      if (errno == EINTR) {
        continue;
      }
      perror("recvfrom");
      return -1;
    }

    if ((size_t)received < sizeof(struct iphdr)) {
      continue;
    }
    ip = (struct iphdr *)buffer;
    header_size = (size_t)ip->ihl * 4;
    if (header_size < sizeof(struct iphdr) ||
        (size_t)received < header_size + sizeof(struct icmphdr)) {
      continue;
    }
    icmp = (struct icmphdr *)(buffer + header_size);
    if (icmp->type != ICMP_ECHOREPLY ||
        ntohs(icmp->un.echo.id) != id ||
        ntohs(icmp->un.echo.sequence) != (uint16_t)seq) {
      continue;
    }

    gettimeofday(&now, NULL);
    *rtt = (now.tv_sec - sent->tv_sec) * 1000.0 +
           (now.tv_usec - sent->tv_usec) / 1000.0;
    *ttl = ip->ttl;
    *bytes = (int)(received - (ssize_t)header_size);
    return 1;
  }

  return -1;
}

int main(int argc, char *argv[]) {
  int flag_c = 0;
  int flag_w = DEFAULT_TIMEOUT;
  int flag_v = 0;
  int opt;
  int status = 1;
  int socket_fd = -1;
  char buffer[2048];
  char packet[PACKET_SIZE];
  char address[INET_ADDRSTRLEN];
  char *host;
  struct sockaddr_in destination;
  struct addrinfo hints;
  struct addrinfo *result = NULL;
  struct sigaction action;
  struct timeval start;
  struct timeval finish;
  uint16_t id;
  int transmitted = 0;
  int received = 0;
  int rtt_first = 1;
  double rtt_min = 0.0;
  double rtt_max = 0.0;
  double rtt_sum = 0.0;
  int rc;

  while ((opt = getopt(argc, argv, "c:w:hv")) != -1) {
    switch (opt) {
    case 'c': // num of packet
      if (parse_positive_int(optarg, &flag_c) != 0) {
        fprintf(stderr, "Invalid packet count: %s\n", optarg);
        usage(argv[0]);
        return 1;
      }
      break;
    case 'w': // sec
      if (parse_positive_int(optarg, &flag_w) != 0) {
        fprintf(stderr, "Invalid timeout: %s\n", optarg);
        usage(argv[0]);
        return 1;
      }
      break;
    case 'h': // usage / exit
      usage(argv[0]);
      return 0;
    case 'v': // verbose
      flag_v = 1;
      break;
    default:
      usage(argv[0]);
      return 1;
    }
  }

  if (optind >= argc) {
    fprintf(stderr, "Missing host\n");
    usage(argv[0]);
    return 1;
  }
  host = argv[optind];

  memset(&hints, 0, sizeof hints);
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_DGRAM;
  rc = getaddrinfo(host, NULL, &hints, &result);
  if (rc != 0) {
    fprintf(stderr, "%s: %s\n", host, gai_strerror(rc));
    return 1;
  }
  memcpy(&destination, result->ai_addr, sizeof destination);
  freeaddrinfo(result);

  if (inet_ntop(AF_INET, &destination.sin_addr, address, sizeof address) ==
      NULL) {
    perror("inet_ntop");
    return 1;
  }

  socket_fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
  if (socket_fd < 0) {
    perror("socket");
    if (errno == EPERM || errno == EACCES) {
      fprintf(stderr, "Raw sockets require root privileges (try sudo)\n");
    }
    return 1;
  }

  memset(&action, 0, sizeof action);
  action.sa_handler = handle_sigint;
  sigemptyset(&action.sa_mask);
  sigaction(SIGINT, &action, NULL);

  id = (uint16_t)(getpid() & 0xffff);
  printf("PING %s (%s) %d(%d) bytes of data.\n", host, address,
         (int)(PACKET_SIZE - sizeof(struct icmphdr)),
         (int)(PACKET_SIZE + sizeof(struct iphdr)));

  gettimeofday(&start, NULL);

  for (int seq = 1; !stop && (flag_c == 0 || transmitted < flag_c); seq++) {
    struct timeval sent;
    int ttl = 0;
    int bytes = 0;
    double rtt = 0.0;
    int reply;

    build_packet(packet, sizeof packet, id, seq);
    gettimeofday(&sent, NULL);

    if (flag_v) {
      printf("[id=%u] sending %zu bytes to %s seq=%d\n", (unsigned)id,
             sizeof packet, address, seq);
    }

    if (sendto(socket_fd, packet, sizeof packet, 0,
               (struct sockaddr *)&destination, sizeof destination) < 0) {
      perror("sendto");
      break;
    }
    transmitted++;

    reply = wait_for_reply(socket_fd, id, seq, flag_w, &sent, buffer,
                           sizeof buffer, &ttl, &bytes, &rtt);
    if (reply == 1) {
      received++;
      rtt_sum += rtt;
      if (rtt_first || rtt < rtt_min) {
        rtt_min = rtt;
      }
      if (rtt_first || rtt > rtt_max) {
        rtt_max = rtt;
      }
      rtt_first = 0;

      printf("%d bytes from %s: icmp_seq=%d ttl=%d time=%.2f ms\n", bytes,
             address, seq, ttl, rtt);
      if (flag_v) {
        printf("[id=%u] received reply for seq=%d\n", (unsigned)id, seq);
      }
    } else if (reply == 0) {
      printf("Request timeout for icmp_seq=%d\n", seq);
    } else {
      break;
    }

    if (!stop && (flag_c == 0 || transmitted < flag_c)) {
      sleep(1);
    }
  }

  gettimeofday(&finish, NULL);

  printf("\n--- %s ping statistics ---\n", host);
  printf("%d packets transmitted, %d received, %.0f%% packet loss, time %.0f ms\n",
         transmitted, received,
         transmitted ? (transmitted - received) * 100.0 / transmitted : 0.0,
         (finish.tv_sec - start.tv_sec) * 1000.0 +
             (finish.tv_usec - start.tv_usec) / 1000.0);
  if (received > 0) {
    printf("rtt min/avg/max = %.2f/%.2f/%.2f ms\n", rtt_min,
           rtt_sum / received, rtt_max);
    status = 0;
  }

  close(socket_fd);
  return status;
}

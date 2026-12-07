/* tcp_sockets_posix.c
 *
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of wolfPSA.
 *
 * wolfPSA is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfPSA is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

/* TCP_Sockets_* of FreeRTOS's tcp_sockets_wrapper.h on POSIX sockets, for
 * the FreeRTOS POSIX port.
 *
 * The POSIX port sends SIGALRM to the running task on each tick, so a
 * blocking call in a task returns EINTR. Connect runs in a critical section,
 * which blocks signals; recv returns 0 on EINTR and on a timeout, which the
 * Mbed TLS BIO wrapper turns into MBEDTLS_ERR_SSL_WANT_READ.
 */

#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "FreeRTOS.h"
#include "task.h"
#include "tcp_sockets_wrapper.h"

struct xSOCKET {
    int fd;
};

static void SetTimeout(int fd, int opt, uint32_t ms)
{
    struct timeval tv;

    tv.tv_sec = (time_t)(ms / 1000);
    tv.tv_usec = (suseconds_t)((ms % 1000) * 1000);
    (void)setsockopt(fd, SOL_SOCKET, opt, &tv, sizeof(tv));
}

static int Connect(const char* host, uint16_t port)
{
    struct addrinfo hints;
    struct addrinfo* res = NULL;
    struct addrinfo* ai;
    char portStr[6];
    int fd = -1;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    (void)snprintf(portStr, sizeof(portStr), "%u", (unsigned)port);

    if (getaddrinfo(host, portStr, &hints, &res) == 0) {
        for (ai = res; ai != NULL && fd < 0; ai = ai->ai_next) {
            fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if (fd >= 0 && connect(fd, ai->ai_addr, ai->ai_addrlen) != 0) {
                (void)close(fd);
                fd = -1;
            }
        }
        freeaddrinfo(res);
    }

    return fd;
}

BaseType_t TCP_Sockets_Connect(Socket_t* pTcpSocket, const char* pHostName,
    uint16_t port, uint32_t receiveTimeoutMs, uint32_t sendTimeoutMs)
{
    Socket_t sock;
    int fd;

    if (pTcpSocket == NULL || pHostName == NULL) {
        return TCP_SOCKETS_ERRNO_EINVAL;
    }

    taskENTER_CRITICAL();
    fd = Connect(pHostName, port);
    taskEXIT_CRITICAL();
    if (fd < 0) {
        return TCP_SOCKETS_ERRNO_ERROR;
    }

    sock = (Socket_t)pvPortMalloc(sizeof(*sock));
    if (sock == NULL) {
        (void)close(fd);
        return TCP_SOCKETS_ERRNO_ENOMEM;
    }
    SetTimeout(fd, SO_RCVTIMEO, receiveTimeoutMs);
    SetTimeout(fd, SO_SNDTIMEO, sendTimeoutMs);
    sock->fd = fd;
    *pTcpSocket = sock;

    return TCP_SOCKETS_ERRNO_NONE;
}

void TCP_Sockets_Disconnect(Socket_t tcpSocket)
{
    if (tcpSocket != NULL) {
        (void)shutdown(tcpSocket->fd, SHUT_RDWR);
        (void)close(tcpSocket->fd);
        vPortFree(tcpSocket);
    }
}

int32_t TCP_Sockets_Send(Socket_t xSocket, const void* pvBuffer,
    size_t xDataLength)
{
    ssize_t ret;

    if (xSocket == NULL || pvBuffer == NULL) {
        return TCP_SOCKETS_ERRNO_EINVAL;
    }

    do {
        ret = send(xSocket->fd, pvBuffer, xDataLength, MSG_NOSIGNAL);
    } while (ret < 0 && errno == EINTR);

    if (ret >= 0) {
        return (int32_t)ret;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
        return TCP_SOCKETS_ERRNO_ENOSPC;
    }
    if (errno == ENOMEM || errno == ENOBUFS) {
        return TCP_SOCKETS_ERRNO_ENOMEM;
    }
    return TCP_SOCKETS_ERRNO_ENOTCONN;
}

int32_t TCP_Sockets_Recv(Socket_t xSocket, void* pvBuffer,
    size_t xBufferLength)
{
    ssize_t ret;

    if (xSocket == NULL || pvBuffer == NULL) {
        return TCP_SOCKETS_ERRNO_EINVAL;
    }

    ret = recv(xSocket->fd, pvBuffer, xBufferLength, 0);
    if (ret > 0) {
        return (int32_t)ret;
    }
    if (ret == 0) {
        return TCP_SOCKETS_ERRNO_ENOTCONN;
    }
    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
        return 0;
    }
    if (errno == ENOMEM || errno == ENOBUFS) {
        return TCP_SOCKETS_ERRNO_ENOMEM;
    }
    return TCP_SOCKETS_ERRNO_ENOTCONN;
}

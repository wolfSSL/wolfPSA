/* psa_store_posix.c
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

/* glibc exposes O_PATH, which the ancestor walk needs to traverse a directory
 * it may not read, only under _GNU_SOURCE. Must precede every include. */
#ifndef _GNU_SOURCE
    #define _GNU_SOURCE
#endif

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#include "psa_config.h"

#if !defined(WOLFPSA_CUSTOM_STORE)

#include <psa_store.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/wc_port.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#include <errno.h>
#include <string.h>

#if defined(_WIN32) || defined(_MSC_VER)
    #include <windows.h>
    #include <aclapi.h>
    #include <fcntl.h>
    #include <io.h>
    #include <wchar.h>
#else
    #include <sys/stat.h>
    #include <unistd.h>
    #include <fcntl.h>
    #include <time.h>
#endif

/* WOLFPSA_STORE_NOT_AVAILABLE / WOLFPSA_STORE_IO_ERROR come from psa_store.h. */
#define WOLFPSA_STORE_MAX_PATH        256

#if defined(_WIN32) || defined(_MSC_VER)
    #define WOLFPSA_MKDIR(path) wolfPSA_StoreMakeDir(path)
    #define WOLFPSA_RMDIR(path) (RemoveDirectoryA(path) ? 0 : -1)
#else
    #define WOLFPSA_MKDIR(path) mkdir((path), 0700)
    #define WOLFPSA_RMDIR(path) rmdir(path)
#endif

typedef struct WOLFPSA_FileStoreCtx {
    XFILE file;
    int is_write;
    int has_temp;
    int write_failed;
    char final_name[WOLFPSA_STORE_MAX_PATH];
    char temp_name[WOLFPSA_STORE_MAX_PATH];
} WOLFPSA_FileStoreCtx;

static void wolfPSA_StoreAbortTemp(WOLFPSA_FileStoreCtx* ctx)
{
    if (ctx != NULL && ctx->has_temp) {
        remove(ctx->temp_name);
        ctx->has_temp = 0;
    }
}

static int wolfPSA_StoreCommitTemp(WOLFPSA_FileStoreCtx* ctx)
{
    int ret = 0;

    if (ctx == NULL || ctx->has_temp == 0) {
        return 0;
    }

#if defined(_WIN32) || defined(_MSC_VER)
    if (!MoveFileExA(ctx->temp_name, ctx->final_name,
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        ret = WOLFPSA_STORE_IO_ERROR;
    }
#else
    if (rename(ctx->temp_name, ctx->final_name) != 0) {
        ret = WOLFPSA_STORE_IO_ERROR;
    }
#endif

    if (ret == 0) {
        ctx->has_temp = 0;
    }

    return ret;
}

#if !defined(_WIN32) && !defined(_MSC_VER)
/* Traversing a directory needs search permission, not read: a 0111 ancestor
 * is a legitimate hardening choice that O_RDONLY would refuse. */
#if defined(O_PATH)
    #define WOLFPSA_O_DIRWALK (O_PATH | O_DIRECTORY | O_CLOEXEC)
#elif defined(O_SEARCH)
    #define WOLFPSA_O_DIRWALK (O_SEARCH | O_DIRECTORY | O_CLOEXEC)
#else
    /* Last resort: this one does need read permission, so a search-only
     * directory in the path is refused. */
    #define WOLFPSA_O_DIRWALK (O_RDONLY | O_DIRECTORY | O_CLOEXEC)
#endif

/* A single path component, so the walk never needs the whole path in memory. */
#define WOLFPSA_STORE_MAX_COMPONENT 256

/* Deeper than any real store path; stops a pathological filesystem from
 * spinning the parent walk. */
#define WOLFPSA_STORE_MAX_DEPTH 256
#endif

/* A path is either fine, refused by the privacy policy, or could not be
 * checked because a syscall failed. The caller fails closed on both of the
 * latter, but only a refusal justifies destroying anything. */
enum {
    WOLFPSA_STORE_PATH_OK = 0,
    WOLFPSA_STORE_PATH_REJECTED,
    WOLFPSA_STORE_PATH_UNKNOWN
};

#if defined(_WIN32) || defined(_MSC_VER)
/* The longest full path the parent walk handles */
#define WOLFPSA_STORE_MAX_FULL_PATH 1024

/* Rights that only a trusted account may have on a volume root, on another
 * parent of the store, and on the store directory. */
#define WOLFPSA_STORE_ROOT_RIGHTS   (WRITE_DAC | WRITE_OWNER | GENERIC_ALL | \
                                     FILE_DELETE_CHILD)
#define WOLFPSA_STORE_PARENT_RIGHTS (WOLFPSA_STORE_ROOT_RIGHTS | DELETE)
#define WOLFPSA_STORE_DIR_RIGHTS    (WOLFPSA_STORE_PARENT_RIGHTS | \
                                     GENERIC_WRITE | FILE_ADD_FILE | \
                                     FILE_ADD_SUBDIRECTORY | \
                                     FILE_WRITE_ATTRIBUTES)

typedef union WOLFPSA_StoreUser {
    TOKEN_USER user;
    BYTE buf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
} WOLFPSA_StoreUser;

/* Security attributes that give the current user, and nobody else, access */
typedef struct WOLFPSA_StoreOwnerOnly {
    SECURITY_ATTRIBUTES attrs;
    SECURITY_DESCRIPTOR desc;
    WOLFPSA_StoreUser owner;
    union {
        ACL acl;
        BYTE buf[sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) +
                 SECURITY_MAX_SID_SIZE];
    } dacl;
} WOLFPSA_StoreOwnerOnly;

static int wolfPSA_StoreGetUser(WOLFPSA_StoreUser* owner)
{
    HANDLE token = NULL;
    DWORD len = 0;
    int ret = WOLFPSA_STORE_IO_ERROR;

    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
        if (GetLastError() != ERROR_NO_TOKEN ||
            !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
            return WOLFPSA_STORE_IO_ERROR;
        }
    }
    if (GetTokenInformation(token, TokenUser, owner, sizeof(*owner), &len)) {
        ret = 0;
    }
    CloseHandle(token);
    return ret;
}

static int wolfPSA_StoreInitOwnerOnly(WOLFPSA_StoreOwnerOnly* sec)
{
    PSID sid;

    XMEMSET(sec, 0, sizeof(*sec));
    if (wolfPSA_StoreGetUser(&sec->owner) != 0) {
        return WOLFPSA_STORE_IO_ERROR;
    }
    sid = sec->owner.user.User.Sid;

    /* The owner is set because an elevated process may otherwise create
     * objects that belong to the Administrators group. */
    if (!InitializeAcl(&sec->dacl.acl, sizeof(sec->dacl), ACL_REVISION) ||
        !AddAccessAllowedAceEx(&sec->dacl.acl, ACL_REVISION,
                               OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
                               FILE_ALL_ACCESS, sid) ||
        !InitializeSecurityDescriptor(&sec->desc,
                                      SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorOwner(&sec->desc, sid, FALSE) ||
        !SetSecurityDescriptorDacl(&sec->desc, TRUE, &sec->dacl.acl, FALSE) ||
        !SetSecurityDescriptorControl(&sec->desc, SE_DACL_PROTECTED,
                                      SE_DACL_PROTECTED)) {
        return WOLFPSA_STORE_IO_ERROR;
    }

    sec->attrs.nLength = sizeof(sec->attrs);
    sec->attrs.lpSecurityDescriptor = &sec->desc;
    sec->attrs.bInheritHandle = FALSE;
    return 0;
}

/* mkdir() with an owner-only ACL */
static int wolfPSA_StoreMakeDir(const char* dirPath)
{
    WOLFPSA_StoreOwnerOnly sec;

    if (wolfPSA_StoreInitOwnerOnly(&sec) != 0) {
        errno = EACCES;
        return -1;
    }
    if (!CreateDirectoryA(dirPath, &sec.attrs)) {
        errno = (GetLastError() == ERROR_ALREADY_EXISTS) ? EEXIST : EACCES;
        return -1;
    }
    return 0;
}

/* TrustedInstaller, which owns the system drive's root */
static int wolfPSA_StoreIsInstaller(PSID sid)
{
    static const DWORD sub[] = {
        80, 956008885, 3418522649U, 1831038044, 1853292631, 2271478464U
    };
    static const SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    DWORD i;

    if (XMEMCMP(GetSidIdentifierAuthority(sid), &nt, sizeof(nt)) != 0 ||
        *GetSidSubAuthorityCount(sid) != XELEM_CNT(sub)) {
        return 0;
    }
    for (i = 0; i < XELEM_CNT(sub); i++) {
        if (*GetSidSubAuthority(sid, i) != sub[i]) {
            return 0;
        }
    }
    return 1;
}

/* The current user, or an account that controls the machine anyway, as root
 * does on POSIX. Owner rights go to the owner, which is checked itself. */
static int wolfPSA_StoreIsTrusted(PSID sid, PSID self)
{
    return IsValidSid(sid) &&
           (EqualSid(sid, self) ||
            IsWellKnownSid(sid, WinLocalSystemSid) ||
            IsWellKnownSid(sid, WinBuiltinAdministratorsSid) ||
            IsWellKnownSid(sid, WinCreatorOwnerRightsSid) ||
            wolfPSA_StoreIsInstaller(sid));
}

/* Refuses a DACL that gives an untrusted account one of the rights */
static int wolfPSA_StoreCheckDacl(PACL dacl, PSID self, DWORD rights)
{
    ACCESS_ALLOWED_ACE* ace;
    void* entry;
    DWORD i;

    /* Without a DACL, everyone has full access */
    if (dacl == NULL) {
        return WOLFPSA_STORE_PATH_REJECTED;
    }
    for (i = 0; i < dacl->AceCount; i++) {
        entry = NULL;
        if (!GetAce(dacl, i, &entry)) {
            return WOLFPSA_STORE_PATH_UNKNOWN;
        }
        ace = (ACCESS_ALLOWED_ACE*)entry;
        if ((ace->Header.AceFlags & INHERIT_ONLY_ACE) != 0 ||
            ace->Header.AceType == ACCESS_DENIED_ACE_TYPE) {
            continue;
        }
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE) {
            return WOLFPSA_STORE_PATH_REJECTED;
        }
        if ((ace->Mask & rights) != 0 &&
            !wolfPSA_StoreIsTrusted((PSID)&ace->SidStart, self)) {
            return WOLFPSA_STORE_PATH_REJECTED;
        }
    }
    return WOLFPSA_STORE_PATH_OK;
}

static int wolfPSA_StoreCheckAcl(const WCHAR* path, PSID self, DWORD rights)
{
    BY_HANDLE_FILE_INFORMATION info;
    PSECURITY_DESCRIPTOR desc = NULL;
    PSID owner = NULL;
    PACL dacl = NULL;
    HANDLE dir;
    int ret = WOLFPSA_STORE_PATH_UNKNOWN;

    dir = CreateFileW(path, READ_CONTROL | FILE_READ_ATTRIBUTES,
                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                      NULL, OPEN_EXISTING,
                      FILE_FLAG_BACKUP_SEMANTICS |
                      FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (dir == INVALID_HANDLE_VALUE) {
        return WOLFPSA_STORE_PATH_UNKNOWN;
    }
    if (!GetFileInformationByHandle(dir, &info)) {
        CloseHandle(dir);
        return WOLFPSA_STORE_PATH_UNKNOWN;
    }
    /* Write access is enough to point a junction somewhere else */
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        rights |= WOLFPSA_STORE_DIR_RIGHTS;
    }
    if (GetSecurityInfo(dir, SE_FILE_OBJECT,
                        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, NULL, &dacl, NULL, &desc) == ERROR_SUCCESS) {
        if (owner == NULL || !wolfPSA_StoreIsTrusted(owner, self)) {
            ret = WOLFPSA_STORE_PATH_REJECTED;
        }
        else {
            ret = wolfPSA_StoreCheckDacl(dacl, self, rights);
        }
        LocalFree(desc);
    }
    CloseHandle(dir);
    return ret;
}

/* Length of the drive or share a full path starts with, or 0 when there is
 * none. The separator counts, but a share may end without one. */
static size_t wolfPSA_StoreRootLen(const WCHAR* path)
{
    size_t len = 0;
    int is_share = 1;
    int parts = 2;

    if (wcsncmp(path, L"\\\\?\\UNC\\", 8) == 0) {
        len = 8;
    }
    else if (wcsncmp(path, L"\\\\?\\", 4) == 0) {
        len = 4;
        is_share = 0;
    }
    else if (wcsncmp(path, L"\\\\", 2) == 0) {
        len = 2;
    }
    else {
        is_share = 0;
    }
    if (!is_share) {
        parts = 1;
    }

    for (; parts > 0; parts--) {
        while (path[len] != L'\\') {
            if (path[len] == L'\0') {
                return (is_share && parts == 1) ? len : 0;
            }
            len++;
        }
        len++;
    }
    return len;
}

/* Checks every directory above path, which it shortens on the way */
static int wolfPSA_StoreCheckParents(WCHAR* path, PSID self)
{
    size_t root = wolfPSA_StoreRootLen(path);
    size_t len = wcslen(path);
    int ret;

    if (root == 0) {
        return WOLFPSA_STORE_PATH_UNKNOWN;
    }
    while (len > root && path[len - 1] == L'\\') {
        len--;
    }
    while (len > root) {
        while (len > root && path[len - 1] != L'\\') {
            len--;
        }
        while (len > root && path[len - 1] == L'\\') {
            len--;
        }
        path[len] = L'\0';
        if (len > root) {
            ret = wolfPSA_StoreCheckAcl(path, self,
                                        WOLFPSA_STORE_PARENT_RIGHTS);
            if (ret != WOLFPSA_STORE_PATH_OK) {
                return ret;
            }
        }
    }
    return wolfPSA_StoreCheckAcl(path, self, WOLFPSA_STORE_ROOT_RIGHTS);
}

/* Checks the parents in the path as written, then the real ones, which
 * differ when a parent is a junction or a symbolic link. */
static int wolfPSA_StoreCheckTree(const char* dirPath)
{
    WOLFPSA_StoreUser owner;
    WCHAR name[WOLFPSA_STORE_MAX_PATH];
    WCHAR path[WOLFPSA_STORE_MAX_FULL_PATH];
    HANDLE dir;
    DWORD len;
    int ret;

    if (wolfPSA_StoreGetUser(&owner) != 0) {
        return WOLFPSA_STORE_PATH_UNKNOWN;
    }
    /* The full path may hold characters outside the ANSI code page */
    if (MultiByteToWideChar(AreFileApisANSI() ? CP_ACP : CP_OEMCP, 0, dirPath,
                            -1, name, WOLFPSA_STORE_MAX_PATH) == 0) {
        return WOLFPSA_STORE_PATH_UNKNOWN;
    }
    ret = wolfPSA_StoreCheckAcl(name, owner.user.User.Sid,
                                WOLFPSA_STORE_DIR_RIGHTS);
    if (ret != WOLFPSA_STORE_PATH_OK) {
        return ret;
    }

    len = GetFullPathNameW(name, WOLFPSA_STORE_MAX_FULL_PATH, path, NULL);
    if (len == 0 || len >= WOLFPSA_STORE_MAX_FULL_PATH) {
        return WOLFPSA_STORE_PATH_UNKNOWN;
    }
    ret = wolfPSA_StoreCheckParents(path, owner.user.User.Sid);
    if (ret != WOLFPSA_STORE_PATH_OK) {
        return ret;
    }

    dir = CreateFileW(name, 0,
                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                      NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (dir == INVALID_HANDLE_VALUE) {
        return WOLFPSA_STORE_PATH_UNKNOWN;
    }
    len = GetFinalPathNameByHandleW(dir, path, WOLFPSA_STORE_MAX_FULL_PATH,
                                    FILE_NAME_OPENED | VOLUME_NAME_DOS);
    CloseHandle(dir);
    if (len == 0 || len >= WOLFPSA_STORE_MAX_FULL_PATH) {
        return WOLFPSA_STORE_PATH_UNKNOWN;
    }
    return wolfPSA_StoreCheckParents(path, owner.user.User.Sid);
}
#endif

static int wolfPSA_StoreCheckLeaf(const char* dirPath)
{
#if defined(_WIN32) || defined(_MSC_VER)
    DWORD attrs;
    size_t len = XSTRLEN(dirPath);
    size_t name = len;

    /* Windows reads "D:", "keys " and "keys.." as another directory than the
     * one in "D:/file", "keys /file" and "keys../file". */
    if (len == 0 || dirPath[len - 1] == ':' || dirPath[len - 1] == ' ') {
        return WOLFPSA_STORE_PATH_REJECTED;
    }
    while (name > 0 && dirPath[name - 1] != '/' && dirPath[name - 1] != '\\' &&
           dirPath[name - 1] != ':') {
        name--;
    }
    if (dirPath[len - 1] == '.' && XSTRCMP(dirPath + name, ".") != 0 &&
        XSTRCMP(dirPath + name, "..") != 0) {
        return WOLFPSA_STORE_PATH_REJECTED;
    }
    attrs = GetFileAttributesA(dirPath);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        return WOLFPSA_STORE_PATH_UNKNOWN;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return WOLFPSA_STORE_PATH_REJECTED;
    }
    return WOLFPSA_STORE_PATH_OK;
#else
    struct stat st;

    if (lstat(dirPath, &st) != 0) {
        return WOLFPSA_STORE_PATH_UNKNOWN;
    }
    if (!S_ISDIR(st.st_mode)) {
        return WOLFPSA_STORE_PATH_REJECTED;
    }
#ifdef S_ISLNK
    if (S_ISLNK(st.st_mode)) {
        return WOLFPSA_STORE_PATH_REJECTED;
    }
#endif
    /* A directory writable by group or other, or owned by neither this euid
     * nor root, lets a local peer rename records out from under the store.
     * Root ownership is accepted, as OpenSSH's safe_path() does. */
    if ((st.st_uid != geteuid() && st.st_uid != 0) ||
        (st.st_mode & 0022) != 0) {
        return WOLFPSA_STORE_PATH_REJECTED;
    }
    return WOLFPSA_STORE_PATH_OK;
#endif
}

#if !defined(_WIN32) && !defined(_MSC_VER)
static int wolfPSA_StoreCheckDirFd(int fd)
{
    struct stat st;
    int sticky;

    if (fstat(fd, &st) != 0) {
        return WOLFPSA_STORE_PATH_UNKNOWN;
    }
    if (!S_ISDIR(st.st_mode)) {
        return WOLFPSA_STORE_PATH_REJECTED;
    }
    if (st.st_uid != geteuid() && st.st_uid != 0) {
        return WOLFPSA_STORE_PATH_REJECTED;
    }
#ifdef S_ISVTX
    sticky = (st.st_mode & S_ISVTX) != 0;
#else
    sticky = 0;
#endif
    /* Unlike the store directory itself, a shared parent such as /tmp is
     * acceptable when sticky: only the owner can rename an entry out of it. */
    if ((st.st_mode & 0022) != 0 && !sticky) {
        return WOLFPSA_STORE_PATH_REJECTED;
    }
    return WOLFPSA_STORE_PATH_OK;
}

/* Walk the path as written, so that every directory holding a component is
 * trusted: whoever can write one can swap that component for a symlink of
 * their own. On success *leafFd is the store directory, left open for the
 * parent walk so the path is not resolved a second time. */
static int wolfPSA_StoreCheckLexical(const char* dirPath, int* leafFd)
{
    char comp[WOLFPSA_STORE_MAX_COMPONENT];
    const char* p = dirPath;
    const char* slash;
    size_t len;
    int fd;
    int next;
    int ret;
    int depth;

    fd = open((dirPath[0] == '/') ? "/" : ".", WOLFPSA_O_DIRWALK);
    if (fd < 0) {
        return WOLFPSA_STORE_PATH_UNKNOWN;
    }

    for (depth = 0; depth < WOLFPSA_STORE_MAX_DEPTH; depth++) {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            *leafFd = fd;
            return WOLFPSA_STORE_PATH_OK;
        }

        slash = strchr(p, '/');
        len = (slash != NULL) ? (size_t)(slash - p) : XSTRLEN(p);
        if (len >= sizeof(comp)) {
            close(fd);
            return WOLFPSA_STORE_PATH_UNKNOWN;
        }
        XMEMCPY(comp, p, len);
        comp[len] = '\0';

        /* "." and ".." are resolved by the kernel and cannot be swapped, so
         * the directory holding them need not be trusted. */
        if (XSTRNCMP(comp, ".", sizeof(comp)) != 0 &&
            XSTRNCMP(comp, "..", sizeof(comp)) != 0) {
            ret = wolfPSA_StoreCheckDirFd(fd);
            if (ret != WOLFPSA_STORE_PATH_OK) {
                close(fd);
                return ret;
            }
        }

        next = openat(fd, comp, WOLFPSA_O_DIRWALK);
        close(fd);
        if (next < 0) {
            return WOLFPSA_STORE_PATH_UNKNOWN;
        }
        fd = next;
        p += len;
    }

    close(fd);
    return WOLFPSA_STORE_PATH_UNKNOWN;
}

/* Whoever can write a real ancestor can rename the store aside, and those
 * ancestors need not appear in the path when a component is a symlink. Takes
 * ownership of fd. */
static int wolfPSA_StoreCheckAncestors(int fd)
{
    struct stat st;
    struct stat parent_st;
    int parent;
    int ret;
    int depth;

    if (fstat(fd, &st) != 0) {
        close(fd);
        return WOLFPSA_STORE_PATH_UNKNOWN;
    }

    for (depth = 0; depth < WOLFPSA_STORE_MAX_DEPTH; depth++) {
        parent = openat(fd, "..", WOLFPSA_O_DIRWALK);
        close(fd);
        if (parent < 0) {
            return WOLFPSA_STORE_PATH_UNKNOWN;
        }
        if (fstat(parent, &parent_st) != 0) {
            close(parent);
            return WOLFPSA_STORE_PATH_UNKNOWN;
        }
        /* The root is its own parent, which is where the walk stops. */
        if (parent_st.st_ino == st.st_ino && parent_st.st_dev == st.st_dev) {
            close(parent);
            return WOLFPSA_STORE_PATH_OK;
        }

        ret = wolfPSA_StoreCheckDirFd(parent);
        if (ret != WOLFPSA_STORE_PATH_OK) {
            close(parent);
            return ret;
        }

        st = parent_st;
        fd = parent;
    }

    close(fd);
    return WOLFPSA_STORE_PATH_UNKNOWN;
}
#endif

static int wolfPSA_StoreCheckPath(const char* dirPath)
{
    int ret = wolfPSA_StoreCheckLeaf(dirPath);
#if defined(_WIN32) || defined(_MSC_VER)
    if (ret == WOLFPSA_STORE_PATH_OK) {
        ret = wolfPSA_StoreCheckTree(dirPath);
    }
#else
    int leafFd = -1;

    if (ret != WOLFPSA_STORE_PATH_OK) {
        return ret;
    }
    ret = wolfPSA_StoreCheckLexical(dirPath, &leafFd);
    if (ret != WOLFPSA_STORE_PATH_OK) {
        return ret;
    }
    ret = wolfPSA_StoreCheckAncestors(leafFd);
#endif
    return ret;
}

static int wolfPSA_StoreValidatePath(const char* dirPath)
{
    return (wolfPSA_StoreCheckPath(dirPath) == WOLFPSA_STORE_PATH_OK)
           ? 0 : WOLFPSA_STORE_IO_ERROR;
}

static int wolfPSA_StoreEnsureDir(const char* dirPath)
{
    int ret;

    if (dirPath == NULL || dirPath[0] == '\0') {
        return WOLFPSA_STORE_IO_ERROR;
    }

    ret = wolfPSA_StoreValidatePath(dirPath);
    if (ret == 0) {
        return 0;
    }

    if (WOLFPSA_MKDIR(dirPath) == 0) {
        ret = wolfPSA_StoreCheckPath(dirPath);
        if (ret == WOLFPSA_STORE_PATH_REJECTED) {
            /* Created here, refused here: do not leave it behind. A check
             * that could not run is not a refusal, so the directory stays. */
            (void)WOLFPSA_RMDIR(dirPath);
        }
        return (ret == WOLFPSA_STORE_PATH_OK) ? 0 : WOLFPSA_STORE_IO_ERROR;
    }

    if (errno == EEXIST) {
        return wolfPSA_StoreValidatePath(dirPath);
    }

    return WOLFPSA_STORE_IO_ERROR;
}

static int wolfPSA_StoreCreateTempFile(WOLFPSA_FileStoreCtx* ctx,
                                       const char* dirPath)
{
    if (ctx == NULL) {
        return WOLFPSA_STORE_IO_ERROR;
    }

#if defined(_WIN32) || defined(_MSC_VER)
    WOLFPSA_StoreOwnerOnly sec;
    char templateBuf[WOLFPSA_STORE_MAX_PATH];
    HANDLE file;
    int ret;
    int fd;

    ret = XSNPRINTF(templateBuf, sizeof(templateBuf),
                    "%s/psa_tmp_%08lx_%08lx_XXXXXX", dirPath,
                    (unsigned long)GetCurrentProcessId(),
                    (unsigned long)GetTickCount());
    if (ret <= 0 || ret >= (int)sizeof(templateBuf)) {
        return WOLFPSA_STORE_IO_ERROR;
    }

    if (_mktemp_s(templateBuf, sizeof(templateBuf)) != 0) {
        return WOLFPSA_STORE_IO_ERROR;
    }

    if (wolfPSA_StoreInitOwnerOnly(&sec) != 0) {
        return WOLFPSA_STORE_IO_ERROR;
    }
    file = CreateFileA(templateBuf, GENERIC_WRITE, 0, &sec.attrs, CREATE_NEW,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        return WOLFPSA_STORE_IO_ERROR;
    }

    fd = _open_osfhandle((intptr_t)file, _O_BINARY | _O_WRONLY);
    if (fd == -1) {
        CloseHandle(file);
        DeleteFileA(templateBuf);
        return WOLFPSA_STORE_IO_ERROR;
    }

    ctx->file = _fdopen(fd, "wb");
    if (ctx->file == NULL) {
        _close(fd);
        DeleteFileA(templateBuf);
        return WOLFPSA_STORE_IO_ERROR;
    }

    {
        size_t copy_len = XSTRLEN(templateBuf);
        if (copy_len >= sizeof(ctx->temp_name)) {
            copy_len = sizeof(ctx->temp_name) - 1;
        }
        XMEMCPY(ctx->temp_name, templateBuf, copy_len);
        ctx->temp_name[copy_len] = '\0';
    }
    ctx->has_temp = 1;

    return 0;
#else
    char templateBuf[WOLFPSA_STORE_MAX_PATH];
    int fd;
    int ret;

    ret = XSNPRINTF(templateBuf, sizeof(templateBuf),
                    "%s/psa_tmp_%08lx_%08lx_XXXXXX", dirPath,
                    (unsigned long)getpid(), (unsigned long)time(NULL));
    if (ret <= 0 || ret >= (int)sizeof(templateBuf)) {
        return WOLFPSA_STORE_IO_ERROR;
    }

    fd = mkstemp(templateBuf);
    if (fd < 0) {
        return WOLFPSA_STORE_IO_ERROR;
    }

    if (fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        close(fd);
        unlink(templateBuf);
        return WOLFPSA_STORE_IO_ERROR;
    }

    ctx->file = fdopen(fd, "wb");
    if (ctx->file == NULL) {
        close(fd);
        unlink(templateBuf);
        return WOLFPSA_STORE_IO_ERROR;
    }

    {
        size_t copy_len = XSTRLEN(templateBuf);
        if (copy_len >= sizeof(ctx->temp_name)) {
            copy_len = sizeof(ctx->temp_name) - 1;
        }
        XMEMCPY(ctx->temp_name, templateBuf, copy_len);
        ctx->temp_name[copy_len] = '\0';
    }
    ctx->has_temp = 1;

    return 0;
#endif
}

static int wolfPSA_Store_Name(int type, unsigned long id1, unsigned long id2,
                              char* name, int nameLen)
{
    int ret = 0;
    const char* str = NULL;
    enum wolfpsa_store_name_suffix { WOLFPSA_STORE_SUFFIX_RESERVE = 48 };

    str = XGETENV("WOLFPSA_TOKEN_PATH");

    if (str == NULL) {
#ifdef WOLFPSA_DEFAULT_TOKEN_PATH
        str = WC_STRINGIFY(WOLFPSA_DEFAULT_TOKEN_PATH);
#else
        /* Default to local store path for sandboxed testing. */
        str = "./.store";
#endif
    }

    if (str == NULL) {
        return -1;
    }
    if (nameLen <= WOLFPSA_STORE_SUFFIX_RESERVE) {
        return -1;
    }
    if (XSTRLEN(str) > (size_t)(nameLen - WOLFPSA_STORE_SUFFIX_RESERVE - 1)) {
        return -1;
    }

    switch (type) {
    case WOLFPSA_STORE_KEY:
        ret = XSNPRINTF(name, nameLen, "%s/psa_key_%016lx_%016lx", str,
                        id1, id2);
        break;
    default:
        ret = -1;
        break;
    }

    return ret;
}

int wolfPSA_Store_Remove(int type, unsigned long id1, unsigned long id2)
{
    int ret;
    const char* str = NULL;
    char name[WOLFPSA_STORE_MAX_PATH] = "\0";

    str = XGETENV("WOLFPSA_NO_STORE");
    if (str != NULL) {
        return WOLFPSA_STORE_NOT_AVAILABLE;
    }

    ret = wolfPSA_Store_Name(type, id1, id2, name, sizeof(name));
    if (ret > 0 && ret < (int)sizeof(name)) {
        ret = 0;
    }
    else if (ret != 0) {
        ret = -1;
    }

    if (ret == 0) {
        ret = remove(name);
        if (ret != 0 && errno == ENOENT) {
            ret = WOLFPSA_STORE_NOT_AVAILABLE;
        }
    }

    return ret;
}

/* Copy the directory part of a record path into dirPath. */
static int wolfPSA_StoreDirOfName(const char* name, char* dirPath,
                                  size_t dirPathSz)
{
    const char* lastSlash = NULL;
    size_t nameLen = XSTRLEN(name);
    size_t dirLen;
    size_t i;

    for (i = 0; i < nameLen; i++) {
        if (name[i] == '/' || name[i] == '\\') {
            lastSlash = &name[i];
        }
    }

    if (lastSlash == NULL) {
        return WOLFPSA_STORE_IO_ERROR;
    }

    dirLen = (size_t)(lastSlash - name);
    if (dirLen == 0 || dirLen >= dirPathSz) {
        return WOLFPSA_STORE_IO_ERROR;
    }

#if !defined(_WIN32) && !defined(_MSC_VER)
    /* lstat() follows a symbolic link whose path ends in "/" or "/." */
    while (dirLen > 1 && (name[dirLen - 1] == '/' ||
           (dirLen > 2 && name[dirLen - 1] == '.' &&
            name[dirLen - 2] == '/'))) {
        dirLen--;
    }
#endif

    XMEMCPY(dirPath, name, dirLen);
    dirPath[dirLen] = '\0';

    return 0;
}

int wolfPSA_Store_OpenSz(int type, unsigned long id1, unsigned long id2, int
                         read,
                         int variableSz, void** store)
{
    int ret = 0;
    const char* str = NULL;
    WOLFPSA_FileStoreCtx* ctx = NULL;
    char name[WOLFPSA_STORE_MAX_PATH] = "\0";

    str = XGETENV("WOLFPSA_NO_STORE");
    if (str != NULL) {
        return WOLFPSA_STORE_NOT_AVAILABLE;
    }

    ret = wolfPSA_Store_Name(type, id1, id2, name, sizeof(name));
    if (ret > 0 && ret < (int)sizeof(name)) {
        ret = 0;
    }
    else if (ret != 0) {
        ret = -1;
    }

    if (ret == 0) {
        ctx = (WOLFPSA_FileStoreCtx*)XMALLOC(sizeof(*ctx), NULL,
                                             DYNAMIC_TYPE_TMP_BUFFER);
        if (ctx == NULL) {
            ret = MEMORY_E;
        }
    }

    if (ret == 0) {
        char dirPath[WOLFPSA_STORE_MAX_PATH];

        XMEMSET(ctx, 0, sizeof(*ctx));
        ctx->file = XBADFILE;
        ctx->is_write = (read == 0);

        {
            size_t finalLen = XSTRLEN(name);
            if (finalLen >= sizeof(ctx->final_name)) {
                ret = WOLFPSA_STORE_IO_ERROR;
            }
            else {
                XMEMCPY(ctx->final_name, name, finalLen + 1);
            }
        }

        if (ret == 0 && read) {
            ctx->file = XFOPEN(name, "rb");
            if (ctx->file == NULL) {
                if (errno == ENOENT) {
                    ret = WOLFPSA_STORE_NOT_AVAILABLE;
                }
                else {
                    ret = WOLFPSA_STORE_IO_ERROR;
                }
            }
            else {
                /* A record is only worth reading back out of a private
                 * directory: a peer that can write the directory can swap the
                 * record for one of its own, which is the substitution the
                 * write path already refuses. Checked after the open, so a
                 * store that does not exist yet still reports "not
                 * available" rather than an I/O error. */
                ret = wolfPSA_StoreDirOfName(name, dirPath, sizeof(dirPath));
                if (ret == 0) {
                    ret = wolfPSA_StoreValidatePath(dirPath);
                }
            }
        }
        else if (ret == 0) {
            ret = wolfPSA_StoreDirOfName(name, dirPath, sizeof(dirPath));
            if (ret == 0) {
                ret = wolfPSA_StoreEnsureDir(dirPath);
            }
            if (ret == 0) {
                ret = wolfPSA_StoreCreateTempFile(ctx, dirPath);
            }
        }
    }

    if (ret == 0 && (ctx->file == NULL || ctx->file == XBADFILE)) {
        ret = WOLFPSA_STORE_IO_ERROR;
    }

    if (ret == 0) {
        *store = ctx;
    }
    else if (ctx != NULL) {
        if (ctx->file != NULL && ctx->file != XBADFILE) {
            XFCLOSE(ctx->file);
        }
        if (ctx->has_temp) {
            wolfPSA_StoreAbortTemp(ctx);
        }
        XFREE(ctx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        ctx = NULL;
    }

    (void)variableSz;
    return ret;
}

int wolfPSA_Store_Open(int type, unsigned long id1, unsigned long id2, int read,
                       void** store)
{
    return wolfPSA_Store_OpenSz(type, id1, id2, read, 0, store);
}

int wolfPSA_Store_Close(void* store)
{
    WOLFPSA_FileStoreCtx* ctx = (WOLFPSA_FileStoreCtx*)store;
    int ret = WOLFPSA_STORE_OK;

    if (ctx != NULL) {
        int commitRet = 0;

        if (ctx->file != XBADFILE && ctx->file != NULL) {
            if (XFCLOSE(ctx->file) != 0) {
                /* Buffered data may have been lost on the way out: mark the
                 * write failed so the commit below aborts instead of
                 * renaming a truncated record over a good one. */
                ctx->write_failed = 1;
                ret = WOLFPSA_STORE_IO_ERROR;
            }
            ctx->file = XBADFILE;
        }

        if (ctx->is_write && ctx->has_temp && ctx->write_failed == 0) {
            commitRet = wolfPSA_StoreCommitTemp(ctx);
            if (commitRet != 0) {
                wolfPSA_StoreAbortTemp(ctx);
                ret = WOLFPSA_STORE_IO_ERROR;
            }
        }
        else if (ctx->has_temp) {
            /* A write handle whose write already failed has nothing
             * committed, and psa_store.h makes this return value the place
             * that is reported. */
            wolfPSA_StoreAbortTemp(ctx);
            if (ctx->is_write && ctx->write_failed) {
                ret = WOLFPSA_STORE_IO_ERROR;
            }
        }

        XMEMSET(ctx, 0, sizeof(*ctx));
        XFREE(ctx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }

    return ret;
}

int wolfPSA_Store_Read(void* store, unsigned char* buffer, int len)
{
    int ret = BUFFER_E;
    WOLFPSA_FileStoreCtx* ctx = (WOLFPSA_FileStoreCtx*)store;

    if (ctx != NULL && ctx->file != XBADFILE && ctx->file != NULL) {
        ret = (int)XFREAD(buffer, 1, len, ctx->file);
        if (ret < len && ferror(ctx->file)) {
            ret = WOLFPSA_STORE_IO_ERROR;
        }
    }

    return ret;
}

int wolfPSA_Store_Write(void* store, unsigned char* buffer, int len)
{
    int ret = BUFFER_E;
    WOLFPSA_FileStoreCtx* ctx = (WOLFPSA_FileStoreCtx*)store;

    if (ctx != NULL && ctx->file != XBADFILE && ctx->file != NULL) {
        ret = (int)XFWRITE(buffer, 1, len, ctx->file);
        if (ret == len) {
            if (XFFLUSH(ctx->file) != 0) {
                ctx->write_failed = 1;
                ret = WOLFPSA_STORE_IO_ERROR;
            }
        }
        else {
            ctx->write_failed = 1;
        }
    }

    return ret;
}

#endif /* !WOLFPSA_CUSTOM_STORE */

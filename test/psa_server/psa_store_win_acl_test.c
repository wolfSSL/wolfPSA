/* psa_store_win_acl_test.c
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

/* The Windows key store: owner-only ACLs on what it creates, and refusal of
 * a store that another account can change. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <psa/crypto.h>

static int failures = 0;
static char base[MAX_PATH];

static void check(const char* what, int ok)
{
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok) {
        failures++;
    }
}

/* Runs cmd.exe with the store's base directory in place of %s */
static void run(const char* fmt)
{
    char cmd[2 * MAX_PATH];

    (void)snprintf(cmd, sizeof(cmd), fmt, base);
    if (system(cmd) != 0) {
        printf("FAIL command: %s\n", cmd);
        failures++;
    }
}

/* Gives everyone rights on a directory or junction in base, or with 0 takes
 * them away */
static void set_everyone(const char* name, DWORD rights)
{
    char path[2 * MAX_PATH];
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD len = sizeof(sid);
    PSECURITY_DESCRIPTOR desc = NULL;
    EXPLICIT_ACCESSA access;
    PACL dacl = NULL;
    PACL changed = NULL;
    HANDLE dir;
    int ok;

    (void)snprintf(path, sizeof(path), "%s\\%s", base, name);
    dir = CreateFileA(path, READ_CONTROL | WRITE_DAC,
                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                      NULL, OPEN_EXISTING,
                      FILE_FLAG_BACKUP_SEMANTICS |
                      FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    memset(&access, 0, sizeof(access));
    access.grfAccessPermissions = rights;
    access.grfAccessMode = (rights != 0) ? GRANT_ACCESS : REVOKE_ACCESS;
    access.grfInheritance = NO_INHERITANCE;
    access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    access.Trustee.ptstrName = (char*)sid;

    ok = dir != INVALID_HANDLE_VALUE &&
         CreateWellKnownSid(WinWorldSid, NULL, sid, &len) &&
         GetSecurityInfo(dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                         NULL, NULL, &dacl, NULL, &desc) == ERROR_SUCCESS;
    ok = ok && SetEntriesInAclA(1, &access, dacl, &changed) == ERROR_SUCCESS;
    ok = ok && SetSecurityInfo(dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                               NULL, NULL, changed, NULL) == ERROR_SUCCESS;
    if (dir != INVALID_HANDLE_VALUE) {
        CloseHandle(dir);
    }
    if (!ok) {
        printf("FAIL set the ACL of %s\n", path);
        failures++;
    }
    LocalFree(changed);
    LocalFree(desc);
}

static void use_store(const char* name)
{
    char env[MAX_PATH + 64];

    (void)snprintf(env, sizeof(env), "WOLFPSA_TOKEN_PATH=%s\\%s", base, name);
    (void)_putenv(env);
}

static psa_status_t import_persistent(psa_key_id_t id)
{
    static const uint8_t data[16] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key = PSA_KEY_ID_NULL;

    psa_set_key_type(&attrs, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attrs, 128);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attrs, PSA_ALG_CTR);
    psa_set_key_lifetime(&attrs, PSA_KEY_LIFETIME_PERSISTENT);
    psa_set_key_id(&attrs, id);
    return psa_import_key(&attrs, data, sizeof(data), &key);
}

static psa_status_t export_persistent(psa_key_id_t id)
{
    uint8_t data[16];
    size_t len = 0;

    return psa_export_key(id, data, sizeof(data), &len);
}

/* A protected DACL whose only entry gives the current user full access */
static int owner_only(const char* path)
{
    union {
        TOKEN_USER user;
        BYTE buf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    } self;
    PSECURITY_DESCRIPTOR desc = NULL;
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    ACCESS_ALLOWED_ACE* ace = NULL;
    void* entry = NULL;
    PSID owner = NULL;
    PACL dacl = NULL;
    HANDLE token = NULL;
    char* text = NULL;
    DWORD len = 0;
    DWORD rev = 0;
    int ok;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return 0;
    }
    ok = GetTokenInformation(token, TokenUser, &self, sizeof(self), &len);
    CloseHandle(token);
    if (!ok || GetNamedSecurityInfoA((char*)path, SE_FILE_OBJECT,
                   OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                   &owner, NULL, &dacl, NULL, &desc) != ERROR_SUCCESS) {
        return 0;
    }
    ok = EqualSid(owner, self.user.User.Sid) && dacl != NULL &&
         dacl->AceCount == 1 && GetAce(dacl, 0, &entry) &&
         GetSecurityDescriptorControl(desc, &control, &rev) &&
         (control & SE_DACL_PROTECTED) != 0;
    if (ok) {
        ace = (ACCESS_ALLOWED_ACE*)entry;
        ok = ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
             ace->Mask == FILE_ALL_ACCESS &&
             EqualSid((PSID)&ace->SidStart, self.user.User.Sid);
    }
    if (!ok && ConvertSecurityDescriptorToStringSecurityDescriptorA(desc,
                   SDDL_REVISION_1,
                   OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                   &text, NULL)) {
        printf("     %s: %s\n", path, text);
        LocalFree(text);
    }
    LocalFree(desc);
    return ok;
}

static void test_new_store(void)
{
    char path[3 * MAX_PATH];
    WIN32_FIND_DATAA found;
    HANDLE find;

    use_store("new");
    check("import into a new store", import_persistent(1) == PSA_SUCCESS);
    check("import into the same store", import_persistent(2) == PSA_SUCCESS);
    check("export from the store", export_persistent(1) == PSA_SUCCESS);

    (void)snprintf(path, sizeof(path), "%s\\new", base);
    check("the store is owner-only", owner_only(path));

    (void)snprintf(path, sizeof(path), "%s\\new\\psa_key_*", base);
    find = FindFirstFileA(path, &found);
    check("a key file exists", find != INVALID_HANDLE_VALUE);
    if (find != INVALID_HANDLE_VALUE) {
        FindClose(find);
        (void)snprintf(path, sizeof(path), "%s\\new\\%s", base,
                       found.cFileName);
        check("the key file is owner-only", owner_only(path));
    }
}

/* Everyone may read the directory: accepted, as mode 0755 is on POSIX */
static void test_readable_store(void)
{
    run("mkdir \"%s\\readable\"");
    set_everyone("readable", FILE_GENERIC_READ | FILE_GENERIC_EXECUTE);
    use_store("readable");
    check("import into a readable store",
          import_persistent(1) == PSA_SUCCESS);
}

/* Everyone may change the directory: refused for writing and reading */
static void test_writable_store(void)
{
    use_store("new");
    set_everyone("new", FILE_GENERIC_READ | FILE_GENERIC_WRITE);
    check("import into a writable store",
          import_persistent(3) == PSA_ERROR_STORAGE_FAILURE);
    check("export from a writable store",
          export_persistent(1) == PSA_ERROR_STORAGE_FAILURE);
    set_everyone("new", 0);
    check("export once it is private again",
          export_persistent(1) == PSA_SUCCESS);
}

/* Everyone may only create files in the directory: refused */
static void test_file_creation(void)
{
    use_store("new");
    set_everyone("new", FILE_ADD_FILE);
    check("export from a store everyone can add files to",
          export_persistent(1) == PSA_ERROR_STORAGE_FAILURE);
    set_everyone("new", 0);
}

/* Everyone may change the permissions or the owner of the store or its parent:
 * refused */
static void test_acl_rights(void)
{
    static const DWORD rights[] = { WRITE_DAC, WRITE_OWNER };
    static const char* const dirs[] = { "acl\\store", "acl" };
    size_t i;
    size_t j;

    run("mkdir \"%s\\acl\"");
    use_store("acl\\store");
    check("import into a private store", import_persistent(1) == PSA_SUCCESS);
    for (i = 0; i < 2; i++) {
        for (j = 0; j < 2; j++) {
            set_everyone(dirs[i], rights[j]);
            check(rights[j] == WRITE_DAC ? "export, everyone has WRITE_DAC" :
                                           "export, everyone has WRITE_OWNER",
                  export_persistent(1) == PSA_ERROR_STORAGE_FAILURE);
            set_everyone(dirs[i], 0);
        }
    }
    check("export once it is private again",
          export_persistent(1) == PSA_SUCCESS);
}

/* A directory without a DACL is open to everyone: refused */
static void test_null_dacl(void)
{
    char path[2 * MAX_PATH];

    run("mkdir \"%s\\nodacl\"");
    (void)snprintf(path, sizeof(path), "%s\\nodacl", base);
    check("remove the DACL",
          SetNamedSecurityInfoA(path, SE_FILE_OBJECT,
                                DACL_SECURITY_INFORMATION, NULL, NULL, NULL,
                                NULL) == ERROR_SUCCESS);
    use_store("nodacl");
    check("import into a store without a DACL",
          import_persistent(1) == PSA_ERROR_STORAGE_FAILURE);
}

/* A relative store below a directory whose name no ANSI code page of a
 * Western system can hold: accepted */
static void test_unicode_parent(void)
{
    WCHAR old[MAX_PATH];
    WCHAR dir[2 * MAX_PATH];
    DWORD len = GetCurrentDirectoryW(MAX_PATH, old);

    (void)_snwprintf(dir, sizeof(dir) / sizeof(dir[0]),
                     L"%hs\\\x0418\x0432\x0430\x043d", base);
    check("enter a directory with a Unicode name",
          len > 0 && len < MAX_PATH && CreateDirectoryW(dir, NULL) &&
          SetCurrentDirectoryW(dir));
    (void)_putenv("WOLFPSA_TOKEN_PATH=.\\store");
    check("import below a Unicode name", import_persistent(1) == PSA_SUCCESS);
    check("export below a Unicode name", export_persistent(1) == PSA_SUCCESS);
    check("leave the directory", SetCurrentDirectoryW(old));
}

/* A drive without a directory, from a private directory on that drive, and
 * store names that end in a space or in dots: all refused */
static void test_ambiguous_path(void)
{
    char old[MAX_PATH];
    char dir[2 * MAX_PATH];
    char env[32];
    DWORD len = GetCurrentDirectoryA(sizeof(old), old);

    run("mkdir \"%s\\drive\"");
    (void)snprintf(dir, sizeof(dir), "%s\\drive", base);
    check("enter a private directory",
          len > 0 && len < sizeof(old) && SetCurrentDirectoryA(dir));
    (void)snprintf(env, sizeof(env), "WOLFPSA_TOKEN_PATH=%.2s", base);
    (void)_putenv(env);
    check("import into a drive without a directory",
          import_persistent(1) == PSA_ERROR_STORAGE_FAILURE);
    check("leave the directory", SetCurrentDirectoryA(old));

    /* Without \\?\, Windows drops the space and creates "space" */
    (void)snprintf(dir, sizeof(dir), "\\\\?\\%s\\space ", base);
    check("create a directory that ends in a space",
          CreateDirectoryA(dir, NULL));
    use_store("space ");
    check("import into a store that ends in a space",
          import_persistent(1) == PSA_ERROR_STORAGE_FAILURE);
    check("remove it", RemoveDirectoryA(dir));

    /* "dots.." is the directory "dots", but "dots../file" is in "dots." */
    (void)snprintf(dir, sizeof(dir), "\\\\?\\%s\\dots.", base);
    check("create a directory that ends in a dot", CreateDirectoryA(dir, NULL));
    use_store("dots..");
    check("import into a store that ends in dots",
          import_persistent(1) == PSA_ERROR_STORAGE_FAILURE);
    check("remove it", RemoveDirectoryA(dir));
    use_store("dots\\.");
    check("import into a store given as its own \".\"",
          import_persistent(1) == PSA_SUCCESS);
}

/* Everyone may rename the store's parent away: refused */
static void test_writable_parent(void)
{
    run("mkdir \"%s\\parent\"");
    use_store("parent\\store");
    check("import below a private parent",
          import_persistent(1) == PSA_SUCCESS);
    set_everyone("parent", FILE_DELETE_CHILD);
    check("import below a parent everyone can change",
          import_persistent(2) == PSA_ERROR_STORAGE_FAILURE);
    check("export below a parent everyone can change",
          export_persistent(1) == PSA_ERROR_STORAGE_FAILURE);
    set_everyone("parent", 0);
    check("export once the parent is private again",
          export_persistent(1) == PSA_SUCCESS);
    set_everyone("parent", DELETE);
    check("export below a parent everyone can rename",
          export_persistent(1) == PSA_ERROR_STORAGE_FAILURE);
}

/* The same right two levels above the store: refused */
static void test_writable_grandparent(void)
{
    run("mkdir \"%s\\top\\mid\"");
    use_store("top\\mid\\store");
    check("import below private parents", import_persistent(1) == PSA_SUCCESS);
    set_everyone("top", FILE_DELETE_CHILD);
    check("export below a grandparent everyone can change",
          export_persistent(1) == PSA_ERROR_STORAGE_FAILURE);
}

/* Everyone may change a junction, the directory that holds it, or the parent
 * of what it points to: all refused */
static void test_junction(void)
{
    run("mkdir \"%s\\link\"");
    run("mkdir \"%s\\target\"");
    run("cd /d \"%s\" && mklink /J link\\to target >NUL");
    use_store("link\\to\\store");
    check("import through a junction", import_persistent(1) == PSA_SUCCESS);
    set_everyone("link\\to", FILE_GENERIC_WRITE);
    check("export through a junction everyone can write to",
          export_persistent(1) == PSA_ERROR_STORAGE_FAILURE);
    set_everyone("link\\to", 0);
    set_everyone("link", FILE_DELETE_CHILD);
    check("export through a junction everyone can replace",
          export_persistent(1) == PSA_ERROR_STORAGE_FAILURE);
    set_everyone("link", 0);
    check("export once the junction is private again",
          export_persistent(1) == PSA_SUCCESS);
    set_everyone("target", FILE_DELETE_CHILD);
    check("import through a junction into a parent everyone can change",
          import_persistent(2) == PSA_ERROR_STORAGE_FAILURE);
    run("rmdir \"%s\\link\\to\"");
}

/* A store given with a trailing backslash is accepted. A junction as the store
 * itself is refused, also when the path ends in "\" or "\.". */
static void test_junction_store(void)
{
    static const char* const names[] = { "leaf", "leaf\\", "leaf\\." };
    size_t i;

    use_store("real\\");
    check("import into a store with a trailing backslash",
          import_persistent(1) == PSA_SUCCESS);
    run("cd /d \"%s\" && mklink /J leaf real >NUL");
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        printf("store \"%s\"\n", names[i]);
        use_store(names[i]);
        check("import into a junction",
              import_persistent(2) == PSA_ERROR_STORAGE_FAILURE);
        check("export from a junction",
              export_persistent(1) == PSA_ERROR_STORAGE_FAILURE);
    }
    run("rmdir \"%s\\leaf\"");
}

int main(void)
{
    char temp[MAX_PATH - 64];
    DWORD len = GetTempPathA(sizeof(temp), temp);

    if (len == 0 || len >= sizeof(temp)) {
        printf("FAIL no temporary directory\n");
        return 1;
    }
    (void)snprintf(base, sizeof(base), "%swolfpsa_acl_%lu", temp,
                   (unsigned long)GetCurrentProcessId());
    if (!CreateDirectoryA(base, NULL) || psa_crypto_init() != PSA_SUCCESS) {
        printf("FAIL setup\n");
        return 1;
    }

    test_new_store();
    test_readable_store();
    test_writable_store();
    test_file_creation();
    test_acl_rights();
    test_null_dacl();
    test_unicode_parent();
    test_ambiguous_path();
    test_writable_parent();
    test_writable_grandparent();
    test_junction();
    test_junction_store();
    run("rmdir /s /q \"%s\"");

    printf("PSA Windows store ACL test: %s\n", failures ? "FAIL" : "OK");
    return failures != 0;
}

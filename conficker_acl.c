#define _WIN32_WINNT 0x0600  // Đảm bảo hỗ trợ Windows Vista trở lên
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <AccCtrl.h>    // Cho SE_FILE_OBJECT
#include <AclAPI.h>     // Cho SetNamedSecurityInfo

void SetConfickerACL(LPCTSTR filePath) {
    SECURITY_DESCRIPTOR sd;
    SID_IDENTIFIER_AUTHORITY worldSidAuth = SECURITY_WORLD_SID_AUTHORITY;
    PSID everyoneSid;
    PACL newAcl;
    DWORD aclSize;

    // 1. Check if file exists
    if (GetFileAttributes(filePath) == INVALID_FILE_ATTRIBUTES) {
        printf("[-] File not found: %s (Error: %d)\n", filePath, GetLastError());
        return;
    }
    printf("[+] File found: %s\n", filePath);`

    // 2. Initialize Security Descriptor
    if (!InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION)) {
        printf("[-] InitializeSecurityDescriptor failed: %d\n", GetLastError());
        return;
    }

    // 3. Get Everyone SID
    if (!AllocateAndInitializeSid(&worldSidAuth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyoneSid)) {
        printf("[-] AllocateAndInitializeSid failed: %d\n", GetLastError());
        return;
    }

    // 4. Calculate ACL size
    aclSize = sizeof(ACL) + GetLengthSid(everyoneSid) + sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD);
    newAcl = (PACL)HeapAlloc(GetProcessHeap(), 0, aclSize);
    if (!newAcl) {
        printf("[-] HeapAlloc failed: %d\n", GetLastError());
        FreeSid(everyoneSid);
        return;
    }

    // 5. Initialize empty ACL
    if (!InitializeAcl(newAcl, aclSize, ACL_REVISION)) {
        printf("[-] InitializeAcl failed: %d\n", GetLastError());
        goto cleanup;
    }

    // 6. Add ACE - Execute + Sync + Read (điều chỉnh để cho phép load)
    // Thêm FILE_READ_DATA để rundll32 có thể map file vào memory
    if (!AddAccessAllowedAce(newAcl, ACL_REVISION, FILE_EXECUTE | SYNCHRONIZE | FILE_TRAVERSE | FILE_READ_DATA, everyoneSid)) {
        printf("[-] AddAccessAllowedAce failed: %d\n", GetLastError());
        goto cleanup;
    }

    // 7. Set DACL
    if (!SetSecurityDescriptorDacl(&sd, TRUE, newAcl, FALSE)) {
        printf("[-] SetSecurityDescriptorDacl failed: %d\n", GetLastError());
        goto cleanup;
    }

    // 8. Apply with no inheritance
    if (SetNamedSecurityInfo((LPTSTR)filePath, SE_FILE_OBJECT,
                            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                            NULL, NULL, newAcl, NULL) == ERROR_SUCCESS) {
        printf("[+] Conficker ACL applied to %s!\n", filePath);
        printf("[*] Run: rundll32 %s,Sleep 10000\n", filePath);
        printf("[*] Then: tasklist /FI \"MODULES eq test_kernel32.dll\"\n");
    } else {
        printf("[-] SetNamedSecurityInfo failed: %d\n", GetLastError());
    }

cleanup:
    if (newAcl) HeapFree(GetProcessHeap(), 0, newAcl);
    if (everyoneSid) FreeSid(everyoneSid);
}

int main() {
    TCHAR* filePath = TEXT("C:\\Users\\Admin\\Documents\\test_kernel32.dll");
    printf("=== Conficker ACL Demo ===\n");
    printf("Target: %s\n", filePath);
    SetConfickerACL(filePath);
    printf("\n[*] Expected AccessChk output:\n");
    printf("R Everyone FILE_EXECUTE FILE_TRAVERSE SYNCHRONIZE FILE_READ_DATA\n");
    return 0;
}
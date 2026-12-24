/*
 * Acciving Spoofer kernel pack driver (WDM, x64).
 *
 * Features:
 *   - SMBIOS live spoof: inline hook of ZwQuerySystemInformation(SystemFirmwareTableInformation)
 *     patches the RSMB table returned to callers (UUID, BIOS/baseboard/chassis/processor/memory
 *     serials, asset tags, SKU/family, OEM strings) with stable per-boot fakes.
 *   - Disk hardware serial spoof: dynamic upper filter on \Device\HarddiskN\DRN, rewrites the
 *     serial inside STORAGE_DEVICE_DESCRIPTOR on IOCTL_STORAGE_QUERY_PROPERTY
 *     (this is what Win32_DiskDrive.SerialNumber / WMI reads).
 *   - Control device \\.\AccivingKernel with IOCTL_ACCIVING_PING returning status.
 *
 * Not implemented here (kernel-only, deep vendor hooks): GPU adapter UUID (D3DKMT), TPM EK,
 * PhysicalDriveN renumbering.
 */

#include <wdm.h>
#include <intrin.h>

#define ACC_TAG 'vccA'
#define ACC_DEVICE_NAME   L"\\Device\\AccivingKernel"
#define ACC_SYMLINK_NAME  L"\\DosDevices\\AccivingKernel"

#define ACC_MAGIC_CTRL   0x4354524CUL  /* 'CTRL' */
#define ACC_MAGIC_FLTR   0x464C5452UL  /* 'FLTR' */
#define ACC_STATUS_MAGIC 0x41434356UL  /* 'ACCV' */
#define ACC_DRIVER_VER   1

#define ACC_CTL_CODE     0x00222000UL  /* CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS) */
#define ACC_IOCTL_PING   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define ACC_IOCTL_STORAGE_QUERY 0x002D1400UL

#define ACC_MAX_FILTERS 32

typedef struct _ACC_STATUS {
    ULONG Magic;
    ULONG Version;
    ULONG SmbiosHooked;
    ULONG HookFailReason;
    ULONG DisksFiltered;
    ULONG Seed;
} ACC_STATUS, *PACC_STATUS;

typedef struct _ACC_FILTER_EXT {
    ULONG Magic;
    PDEVICE_OBJECT LowerDevice;
    ULONG DiskIndex;
} ACC_FILTER_EXT, *PACC_FILTER_EXT;

typedef struct _ACC_CTRL_EXT {
    ULONG Magic;
} ACC_CTRL_EXT, *PACC_CTRL_EXT;

typedef struct _ACC_FW_INFO {
    ULONG ProviderSignature;
    ULONG Action;
    ULONG TableID;
    ULONG TableBufferLength;
    UCHAR TableBuffer[1];
} ACC_FW_INFO, *PACC_FW_INFO;

/* Minimal STORAGE_PROPERTY_QUERY / STORAGE_DEVICE_DESCRIPTOR (avoid header drift) */
typedef struct _ACC_SPQ {
    ULONG PropertyId;
    ULONG QueryType;
    UCHAR AdditionalParameters[1];
} ACC_SPQ;

typedef struct _ACC_SDD {
    ULONG Version;
    ULONG Size;
    UCHAR DeviceType;
    UCHAR DeviceTypeModifier;
    BOOLEAN RemovableMedia;
    BOOLEAN CommandQueueing;
    ULONG VendorIdOffset;
    ULONG ProductIdOffset;
    ULONG ProductRevisionOffset;
    ULONG SerialNumberOffset;
    ULONG BusType;
    ULONG RawPropertiesLength;
} ACC_SDD;

typedef NTSTATUS (*PFN_QSI)(ULONG, PVOID, ULONG, PULONG);

static PDEVICE_OBJECT g_ControlDevice = NULL;
static PDEVICE_OBJECT g_Filters[ACC_MAX_FILTERS];
static ULONG g_FilterCount = 0;
static ULONG g_Seed = 0x13572468UL;

static ULONG g_SmbiosHooked = 0;
static ULONG g_HookReason = 0;
static PVOID g_TargetFn = NULL;
static UCHAR g_OrigBytes[32];
static ULONG g_PatchSize = 0;
static UCHAR* g_Trampoline = NULL;

/* ---------------------------------------------------------------- PRNG */

static ULONG acc_rand(ULONG s)
{
    s ^= s << 13;
    s ^= s >> 17;
    s ^= s << 5;
    return s;
}

static VOID acc_fake_serial(ULONG key, ULONG len, UCHAR* out)
{
    static const char cs[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    ULONG s = g_Seed ^ key;
    ULONG i;
    if (s == 0) s = 0x9E3779B9UL;
    for (i = 0; i < len; i++) {
        s = acc_rand(s);
        out[i] = (UCHAR)cs[s % (sizeof(cs) - 1)];
    }
}

/* ---------------------------------------------------------------- SMBIOS patcher */

static UCHAR* acc_smbios_string(UCHAR* table, ULONG tableLen, UCHAR* st, UCHAR len, UCHAR idx)
{
    UCHAR* p;
    UCHAR* end = table + tableLen;
    ULONG cur = 1;
    if (idx == 0) return NULL;
    p = st + len;
    while (p < end) {
        UCHAR* s;
        if (*p == 0) break;
        s = p;
        while (p < end && *p != 0) p++;
        if (cur == idx) return s;
        cur++;
        if (p < end) p++;
    }
    return NULL;
}

static VOID acc_patch_string(UCHAR* table, ULONG tableLen, UCHAR* st, UCHAR len,
                             UCHAR idx, USHORT handle, UCHAR type, UCHAR field)
{
    UCHAR* s = acc_smbios_string(table, tableLen, st, len, idx);
    ULONG slen = 0;
    UCHAR fake[80];
    ULONG key;
    ULONG i;
    if (!s) return;
    while (s + slen < table + tableLen && s[slen] != 0 && slen < sizeof(fake)) slen++;
    if (slen < 2 || slen >= sizeof(fake)) return;
    key = ((ULONG)type << 24) ^ ((ULONG)field << 16) ^ ((ULONG)handle << 4) ^ slen ^ 0x5A5A1234UL;
    acc_fake_serial(key, slen, fake);
    for (i = 0; i < slen; i++) s[i] = fake[i];
}

static VOID acc_patch_smbios_table(UCHAR* raw, ULONG rawLen)
{
    ULONG total;
    UCHAR* table;
    ULONG off = 0;
    if (rawLen < 8) return;
    total = *(ULONG*)(raw + 4);
    if (total == 0 || total > rawLen - 8) return;
    table = raw + 8;
    while (off + 4 <= total) {
        UCHAR type = table[off];
        UCHAR len = table[off + 1];
        USHORT handle = *(USHORT*)(table + off + 2);
        UCHAR* st = table + off;
        ULONG p;
        if (len < 4 || off + len > total) break;

        if (type == 1 && len >= 8) {
            UCHAR uuid[16];
            ULONG s = g_Seed ^ ((ULONG)handle << 8) ^ 0x51A7U;
            int i;
            acc_patch_string(table, total, st, len, st[7], handle, type, 7);
            if (len > 0x19) acc_patch_string(table, total, st, len, st[0x19], handle, type, 0x19);
            if (len > 0x1A) acc_patch_string(table, total, st, len, st[0x1A], handle, type, 0x1A);
            if (len >= 0x18) {
                for (i = 0; i < 16; i++) {
                    s = acc_rand(s);
                    uuid[i] = (UCHAR)(s >> 16);
                }
                uuid[7] = (UCHAR)((uuid[7] & 0x0F) | 0x40);
                uuid[8] = (UCHAR)((uuid[8] & 0x3F) | 0x80);
                for (i = 0; i < 16; i++) st[8 + i] = uuid[i];
            }
        } else if (type == 2 && len >= 9) {
            acc_patch_string(table, total, st, len, st[7], handle, type, 7);
            acc_patch_string(table, total, st, len, st[8], handle, type, 8);
        } else if (type == 3 && len >= 9) {
            acc_patch_string(table, total, st, len, st[7], handle, type, 7);
            acc_patch_string(table, total, st, len, st[8], handle, type, 8);
        } else if (type == 4 && len >= 0x23) {
            acc_patch_string(table, total, st, len, st[0x20], handle, type, 0x20);
            acc_patch_string(table, total, st, len, st[0x21], handle, type, 0x21);
            if (len > 0x22) acc_patch_string(table, total, st, len, st[0x22], handle, type, 0x22);
        } else if (type == 17 && len >= 0x1B) {
            acc_patch_string(table, total, st, len, st[0x18], handle, type, 0x18);
            acc_patch_string(table, total, st, len, st[0x19], handle, type, 0x19);
            acc_patch_string(table, total, st, len, st[0x1A], handle, type, 0x1A);
        } else if (type == 11 && len >= 5) {
            UCHAR cnt = st[4];
            UCHAR k;
            if (cnt > 24) cnt = 24;
            for (k = 1; k <= cnt; k++)
                acc_patch_string(table, total, st, len, k, handle, type, k);
        }

        p = off + len;
        while (p + 1 < total && !(table[p] == 0 && table[p + 1] == 0)) p++;
        p += 2;
        if (p <= off || p > total) break;
        off = p;
    }
}

/* ---------------------------------------------------------------- x64 length decoder */

static int acc_modrm_len(const UCHAR* p, ULONG avail)
{
    UCHAR m, mod, rm;
    ULONG len = 1;
    if (avail < 1) return -1;
    m = p[0];
    mod = (UCHAR)(m >> 6);
    rm = (UCHAR)(m & 7);
    if (mod != 3 && rm == 4) {
        UCHAR sib;
        if (avail < len + 1) return -1;
        sib = p[len];
        len++;
        if (mod == 0 && (sib & 7) == 5) len += 4;
    }
    if (mod == 0 && rm == 5) len += 4;
    else if (mod == 1) len += 1;
    else if (mod == 2) len += 4;
    return (int)len;
}

static ULONG acc_inst_len(const UCHAR* p, ULONG max)
{
    ULONG i = 0;
    BOOLEAN opsize16 = FALSE, addrsize32 = FALSE, rexw = FALSE;
    UCHAR op;
    ULONG imm = 0;
    BOOLEAN has_modrm = FALSE;
    ULONG total;

    if (max < 1) return 0;
    for (;;) {
        UCHAR b;
        if (i >= max) return 0;
        b = p[i];
        if (b == 0x66) { opsize16 = TRUE; i++; continue; }
        if (b == 0x67) { addrsize32 = TRUE; i++; continue; }
        if (b == 0xF0 || b == 0xF2 || b == 0xF3 || b == 0x2E || b == 0x36 || b == 0x3E ||
            b == 0x26 || b == 0x64 || b == 0x65) { i++; continue; }
        break;
    }
    if (i >= max) return 0;
    if ((p[i] & 0xF0) == 0x40) {
        rexw = (p[i] & 0x08) != 0;
        i++;
    }
    if (i >= max) return 0;
    op = p[i++];

    if (op == 0x0F) {
        UCHAR op2;
        ULONG imm2 = 0;
        BOOLEAN m2 = FALSE;
        if (i >= max) return 0;
        op2 = p[i++];
        if (op2 == 0x38) { if (i >= max) return 0; i++; m2 = TRUE; }
        else if (op2 == 0x3A) { if (i >= max) return 0; i++; m2 = TRUE; imm2 = 1; }
        else {
            switch (op2) {
            case 0x05: case 0x06: case 0x07: case 0x08: case 0x09: case 0x0B:
            case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35: case 0x37:
            case 0x77: case 0xA0: case 0xA1: case 0xA2: case 0xA8: case 0xA9: case 0xAA:
                m2 = FALSE; break;
            case 0x80: case 0x81: case 0x82: case 0x83:
            case 0x84: case 0x85: case 0x86: case 0x87:
            case 0x88: case 0x89: case 0x8A: case 0x8B:
            case 0x8C: case 0x8D: case 0x8E: case 0x8F:
                m2 = FALSE; imm2 = opsize16 ? 2 : 4; break;
            default:
                if (op2 >= 0xC8 && op2 <= 0xCF) { m2 = FALSE; break; }
                m2 = TRUE;
                if (op2 == 0x70 || op2 == 0x71 || op2 == 0x72 || op2 == 0x73 ||
                    op2 == 0xA4 || op2 == 0xAC || op2 == 0xC2 || op2 == 0xC4 ||
                    op2 == 0xC5 || op2 == 0xC6) imm2 = 1;
                break;
            }
        }
        total = i;
        if (m2) {
            int ml = acc_modrm_len(p + total, max - total);
            if (ml < 0) return 0;
            total += (ULONG)ml;
        }
        total += imm2;
        return (total <= max) ? total : 0;
    }

    switch (op) {
    case 0x00: case 0x01: case 0x02: case 0x03:
    case 0x08: case 0x09: case 0x0A: case 0x0B:
    case 0x10: case 0x11: case 0x12: case 0x13:
    case 0x18: case 0x19: case 0x1A: case 0x1B:
    case 0x20: case 0x21: case 0x22: case 0x23:
    case 0x28: case 0x29: case 0x2A: case 0x2B:
    case 0x30: case 0x31: case 0x32: case 0x33:
    case 0x38: case 0x39: case 0x3A: case 0x3B:
    case 0x63: case 0x84: case 0x85: case 0x86: case 0x87:
    case 0x88: case 0x89: case 0x8A: case 0x8B: case 0x8C: case 0x8D: case 0x8E: case 0x8F:
    case 0xD0: case 0xD1: case 0xD2: case 0xD3:
    case 0xFE: case 0xFF:
        has_modrm = TRUE; imm = 0; break;
    case 0x80: case 0x83: case 0xC0: case 0xC1: case 0xC6:
    case 0x6B: case 0xF6:
        has_modrm = TRUE; imm = 1; break;
    case 0x81: case 0xC7: case 0x69: case 0xF7:
        has_modrm = TRUE; imm = opsize16 ? 2 : 4; break;
    case 0x04: case 0x0C: case 0x14: case 0x1C: case 0x24: case 0x2C: case 0x34: case 0x3C:
    case 0x6A: case 0xA8: case 0xCD: case 0xE4: case 0xE5: case 0xE6: case 0xE7:
    case 0x70: case 0x71: case 0x72: case 0x73: case 0x74: case 0x75: case 0x76: case 0x77:
    case 0x78: case 0x79: case 0x7A: case 0x7B: case 0x7C: case 0x7D: case 0x7E: case 0x7F:
    case 0xE0: case 0xE1: case 0xE2: case 0xE3: case 0xEB:
        imm = 1; break;
    case 0x05: case 0x0D: case 0x15: case 0x1D: case 0x25: case 0x2D: case 0x35: case 0x3D:
    case 0x68: case 0xA9: case 0xE8: case 0xE9:
        imm = opsize16 && op != 0xE8 && op != 0xE9 ? 2 : 4; break;
    case 0x50: case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57:
    case 0x58: case 0x59: case 0x5A: case 0x5B: case 0x5C: case 0x5D: case 0x5E: case 0x5F:
    case 0x90: case 0x91: case 0x92: case 0x93: case 0x94: case 0x95: case 0x96: case 0x97:
    case 0x98: case 0x99: case 0x9B: case 0x9C: case 0x9D: case 0x9E: case 0x9F:
    case 0xA4: case 0xA5: case 0xA6: case 0xA7: case 0xAA: case 0xAB: case 0xAC: case 0xAD:
    case 0xAE: case 0xAF: case 0xC3: case 0xC9: case 0xCB: case 0xCC: case 0xCE: case 0xCF:
    case 0xEC: case 0xED: case 0xEE: case 0xEF: case 0xF4: case 0xF5: case 0xF8: case 0xF9:
    case 0xFA: case 0xFB: case 0xFC: case 0xFD:
        imm = 0; break;
    case 0xB0: case 0xB1: case 0xB2: case 0xB3: case 0xB4: case 0xB5: case 0xB6: case 0xB7:
        imm = 1; break;
    case 0xB8: case 0xB9: case 0xBA: case 0xBB: case 0xBC: case 0xBD: case 0xBE: case 0xBF:
        imm = rexw ? 8 : (opsize16 ? 2 : 4); break;
    case 0xA0: case 0xA1: case 0xA2: case 0xA3:
        imm = addrsize32 ? 4 : 8; break;
    case 0xC2: case 0xCA: imm = 2; break;
    case 0xC8: imm = 3; break;
    default:
        return 0;
    }

    total = i;
    if (has_modrm) {
        int ml = acc_modrm_len(p + total, max - total);
        UCHAR reg;
        if (ml < 0) return 0;
        reg = (UCHAR)((p[total] >> 3) & 7);
        total += (ULONG)ml;
        if ((op == 0xF6 || op == 0xF7) && !(reg == 0 || reg == 1)) imm = 0;
    }
    total += imm;
    return (total <= max) ? total : 0;
}

static VOID acc_write_code(PVOID addr, const UCHAR* bytes, ULONG len)
{
    KIRQL oldIrql;
    UINT64 cr0;
    KeRaiseIrql(HIGH_LEVEL, &oldIrql);
    cr0 = __readcr0();
    __writecr0(cr0 & ~0x10000ULL);
    RtlCopyMemory(addr, bytes, len);
    __writecr0(cr0);
    KeLowerIrql(oldIrql);
}

/* ---------------------------------------------------------------- hook */

static NTSTATUS AccHookedQsi(ULONG cls, PVOID buf, ULONG len, PULONG retlen)
{
    NTSTATUS st;
    PFN_QSI orig = (PFN_QSI)g_Trampoline;
    if (!orig) return STATUS_UNSUCCESSFUL;
    st = orig(cls, buf, len, retlen);
    if (st == STATUS_SUCCESS && cls == 76 && buf != NULL && len >= 0x18) {
        PACC_FW_INFO info = (PACC_FW_INFO)buf;
        if (info->ProviderSignature == 0x52534D42UL && info->Action == 1) {
            ULONG tblLen = info->TableBufferLength;
            if (tblLen >= 8 && tblLen <= len - 0x10) {
                acc_patch_smbios_table(info->TableBuffer, tblLen);
            }
        }
    }
    return st;
}

static BOOLEAN AccHookSmbios(VOID)
{
    UNICODE_STRING name;
    PVOID fn;
    PFN_QSI orig;
    ULONG patch = 0;
    UCHAR hook[14];
    ULONG i;
    typedef struct { ULONG Length; ULONG Options; } ACC_CI;
    ACC_CI ci;

    RtlInitUnicodeString(&name, L"ZwQuerySystemInformation");
    fn = MmGetSystemRoutineAddress(&name);
    if (!fn) {
        g_HookReason = 1;
        return FALSE;
    }

    ci.Length = sizeof(ci);
    ci.Options = 0;
    orig = (PFN_QSI)fn;
    if (NT_SUCCESS(orig(103, &ci, sizeof(ci), NULL)) && (ci.Options & 0x3F00UL)) {
        g_HookReason = 2; /* HVCI / memory integrity is on */
        return FALSE;
    }

    while (patch < 14) {
        ULONG il = acc_inst_len((const UCHAR*)fn + patch, 32 - patch);
        if (!il || patch + il > 32) {
            g_HookReason = 3; /* unsupported prologue */
            return FALSE;
        }
        patch += il;
    }

    g_Trampoline = (UCHAR*)ExAllocatePool2(POOL_FLAG_NON_PAGED_EXECUTE, 64, ACC_TAG);
    if (!g_Trampoline) {
        g_HookReason = 4;
        return FALSE;
    }

    RtlCopyMemory(g_Trampoline, fn, patch);
    g_Trampoline[patch + 0] = 0xFF;
    g_Trampoline[patch + 1] = 0x25;
    *(ULONG*)(g_Trampoline + patch + 2) = 0;
    *(PVOID*)(g_Trampoline + patch + 6) = (PVOID)((UCHAR*)fn + patch);

    RtlCopyMemory(g_OrigBytes, fn, patch);
    g_TargetFn = fn;
    g_PatchSize = patch;

    for (i = 0; i < 14; i++) hook[i] = 0;
    hook[0] = 0xFF;
    hook[1] = 0x25;
    *(ULONG*)(hook + 2) = 0;
    *(PVOID*)(hook + 6) = (PVOID)&AccHookedQsi;

    acc_write_code(fn, hook, 14);
    g_SmbiosHooked = 1;
    g_HookReason = 0;
    return TRUE;
}

static VOID AccUnhookSmbios(VOID)
{
    if (g_SmbiosHooked && g_TargetFn) {
        acc_write_code(g_TargetFn, g_OrigBytes, g_PatchSize);
        g_SmbiosHooked = 0;
    }
    if (g_Trampoline) {
        ExFreePoolWithTag(g_Trampoline, ACC_TAG);
        g_Trampoline = NULL;
    }
    g_TargetFn = NULL;
    g_PatchSize = 0;
}

/* ---------------------------------------------------------------- disk filter */

static NTSTATUS AccQueryCompletion(PDEVICE_OBJECT dev, PIRP irp, PVOID context)
{
    UNREFERENCED_PARAMETER(dev);
    if (NT_SUCCESS(irp->IoStatus.Status) && irp->IoStatus.Information >= 36) {
        ULONG outLen = (ULONG)irp->IoStatus.Information;
        UCHAR* buf = (UCHAR*)irp->AssociatedIrp.SystemBuffer;
        ULONG propId = (ULONG)(ULONG_PTR)context;
        if (buf && propId == 0) {
            ULONG size = *(ULONG*)(buf + 4);
            ULONG serialOff = *(ULONG*)(buf + 24);
            if (size >= 36 && size <= outLen && serialOff != 0 && serialOff < outLen) {
                UCHAR* s = buf + serialOff;
                ULONG slen = 0;
                while (serialOff + slen < outLen && s[slen] != 0 && slen < 128) slen++;
                if (slen >= 4) {
                    UCHAR fake[128];
                    ULONG i;
                    acc_fake_serial(0x5E21A1UL ^ (outLen << 8) ^ serialOff ^ slen, slen, fake);
                    for (i = 0; i < slen; i++) s[i] = fake[i];
                }
            }
        }
    }
    if (irp->PendingReturned) IoMarkIrpPending(irp);
    return STATUS_SUCCESS;
}

static NTSTATUS AccPassThrough(PDEVICE_OBJECT dev, PIRP irp)
{
    PACC_FILTER_EXT ext = (PACC_FILTER_EXT)dev->DeviceExtension;
    if (ext && ext->Magic == ACC_MAGIC_CTRL) {
        irp->IoStatus.Status = STATUS_SUCCESS;
        irp->IoStatus.Information = 0;
        IoCompleteRequest(irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }
    IoSkipCurrentIrpStackLocation(irp);
    return IoCallDriver(ext->LowerDevice, irp);
}

static NTSTATUS AccDispatchControl(PDEVICE_OBJECT dev, PIRP irp)
{
    PACC_FILTER_EXT ext = (PACC_FILTER_EXT)dev->DeviceExtension;
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);

    if (ext && ext->Magic == ACC_MAGIC_CTRL) {
        ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
        if (code == ACC_IOCTL_PING) {
            ULONG outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;
            PACC_STATUS st = (PACC_STATUS)irp->AssociatedIrp.SystemBuffer;
            if (st && outLen >= sizeof(ACC_STATUS)) {
                st->Magic = ACC_STATUS_MAGIC;
                st->Version = ACC_DRIVER_VER;
                st->SmbiosHooked = g_SmbiosHooked;
                st->HookFailReason = g_HookReason;
                st->DisksFiltered = g_FilterCount;
                st->Seed = g_Seed;
                irp->IoStatus.Information = sizeof(ACC_STATUS);
                irp->IoStatus.Status = STATUS_SUCCESS;
            } else {
                irp->IoStatus.Information = 0;
                irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
            }
        } else {
            irp->IoStatus.Information = 0;
            irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        }
        IoCompleteRequest(irp, IO_NO_INCREMENT);
        return irp->IoStatus.Status;
    }

    if (stack->Parameters.DeviceIoControl.IoControlCode == ACC_IOCTL_STORAGE_QUERY) {
        PVOID buf = irp->AssociatedIrp.SystemBuffer;
        ULONG inLen = stack->Parameters.DeviceIoControl.InputBufferLength;
        ULONG_PTR ctx = 0xFFFFFFFFUL;
        if (buf && inLen >= 8) {
            ctx = (ULONG_PTR)(((ACC_SPQ*)buf)->PropertyId);
        }
        IoCopyCurrentIrpStackLocationToNext(irp);
        IoSetCompletionRoutine(irp, AccQueryCompletion, (PVOID)ctx, TRUE, TRUE, TRUE);
        return IoCallDriver(ext->LowerDevice, irp);
    }
    IoSkipCurrentIrpStackLocation(irp);
    return IoCallDriver(ext->LowerDevice, irp);
}

static VOID AccMakeDiskName(WCHAR* out, ULONG idx)
{
    static const WCHAR pfx[] = L"\\Device\\Harddisk";
    static const WCHAR mid[] = L"\\DR";
    ULONG o = 0;
    WCHAR digits[12];
    ULONG n = 0;
    ULONG k;
    while (pfx[o] != 0) { out[o] = pfx[o]; o++; }
    if (idx == 0) digits[n++] = L'0';
    while (idx > 0) { digits[n++] = (WCHAR)(L'0' + (idx % 10)); idx /= 10; }
    for (k = n; k > 0; k--) out[o++] = digits[k - 1];
    k = 0;
    while (mid[k] != 0) { out[o++] = mid[k]; k++; }
    if (n == 0) out[o++] = L'0';
    for (k = n; k > 0; k--) out[o++] = digits[k - 1];
    out[o] = 0;
}

static VOID AccAttachDisks(VOID)
{
    ULONG i;
    for (i = 0; i < ACC_MAX_FILTERS; i++) {
        WCHAR nameBuf[64];
        UNICODE_STRING devName;
        PFILE_OBJECT fileObj = NULL;
        PDEVICE_OBJECT diskDev = NULL;
        PDEVICE_OBJECT filterDev = NULL;
        PACC_FILTER_EXT ext = NULL;
        NTSTATUS st;

        AccMakeDiskName(nameBuf, i);
        RtlInitUnicodeString(&devName, nameBuf);
        st = IoGetDeviceObjectPointer(&devName, FILE_READ_DATA, &fileObj, &diskDev);
        if (!NT_SUCCESS(st) || diskDev == NULL) {
            if (fileObj) ObDereferenceObject(fileObj);
            continue;
        }
        st = IoCreateDevice(g_ControlDevice->DriverObject, sizeof(ACC_FILTER_EXT), NULL,
                            FILE_DEVICE_DISK, FILE_DEVICE_SECURE_OPEN, FALSE, &filterDev);
        if (!NT_SUCCESS(st)) {
            ObDereferenceObject(fileObj);
            continue;
        }
        ext = (PACC_FILTER_EXT)filterDev->DeviceExtension;
        ext->Magic = ACC_MAGIC_FLTR;
        ext->DiskIndex = i;
        ext->LowerDevice = IoAttachDeviceToDeviceStack(filterDev, diskDev);
        if (!ext->LowerDevice) {
            IoDeleteDevice(filterDev);
            ObDereferenceObject(fileObj);
            continue;
        }
        filterDev->Flags |= (diskDev->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO | DO_POWER_PAGABLE));
        filterDev->Characteristics = diskDev->Characteristics;
        filterDev->DeviceType = diskDev->DeviceType;
        filterDev->Flags &= ~DO_DEVICE_INITIALIZING;
        g_Filters[g_FilterCount++] = filterDev;
        ObDereferenceObject(fileObj);
    }
}

static VOID AccDetachDisks(VOID)
{
    ULONG i;
    for (i = 0; i < g_FilterCount; i++) {
        PDEVICE_OBJECT f = g_Filters[i];
        if (f) {
            PACC_FILTER_EXT ext = (PACC_FILTER_EXT)f->DeviceExtension;
            if (ext && ext->LowerDevice) IoDetachDevice(ext->LowerDevice);
            IoDeleteDevice(f);
            g_Filters[i] = NULL;
        }
    }
    g_FilterCount = 0;
}

/* ---------------------------------------------------------------- driver entry */

static VOID AccUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING sym;
    UNREFERENCED_PARAMETER(DriverObject);
    AccUnhookSmbios();
    AccDetachDisks();
    RtlInitUnicodeString(&sym, ACC_SYMLINK_NAME);
    IoDeleteSymbolicLink(&sym);
    if (g_ControlDevice) {
        IoDeleteDevice(g_ControlDevice);
        g_ControlDevice = NULL;
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS st;
    UNICODE_STRING devName, symName;
    ULONG i;
    PACC_CTRL_EXT ctrlExt;

    UNREFERENCED_PARAMETER(RegistryPath);

    {
        LARGE_INTEGER t;
        KeQuerySystemTime(&t);
        g_Seed = (ULONG)(t.QuadPart >> 8) ^ (ULONG)(t.QuadPart >> 32) ^ 0xA5C3F17BUL;
        if (g_Seed == 0) g_Seed = 0x13572468UL;
    }

    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
        DriverObject->MajorFunction[i] = AccPassThrough;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = AccDispatchControl;
    DriverObject->DriverUnload = AccUnload;

    RtlInitUnicodeString(&devName, ACC_DEVICE_NAME);
    st = IoCreateDevice(DriverObject, sizeof(ACC_CTRL_EXT), &devName,
                        FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &g_ControlDevice);
    if (!NT_SUCCESS(st)) return st;
    ctrlExt = (PACC_CTRL_EXT)g_ControlDevice->DeviceExtension;
    ctrlExt->Magic = ACC_MAGIC_CTRL;
    g_ControlDevice->Flags &= ~DO_DEVICE_INITIALIZING;

    RtlInitUnicodeString(&symName, ACC_SYMLINK_NAME);
    st = IoCreateSymbolicLink(&symName, &devName);
    if (!NT_SUCCESS(st)) {
        IoDeleteDevice(g_ControlDevice);
        g_ControlDevice = NULL;
        return st;
    }

    AccHookSmbios();
    AccAttachDisks();

    DbgPrint("[Acciving] kernel pack loaded: smbiosHook=%lu reason=%lu disks=%lu\n",
             g_SmbiosHooked, g_HookReason, g_FilterCount);
    return STATUS_SUCCESS;
}

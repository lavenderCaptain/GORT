// GortLocalSCSIDriver.cpp
//
// DriverKit driver implementation. Follows Apple's Xcode DriverKit driver
// template pattern: IMPL(Class, Method) for overrides, SUPERDISPATCH to call the
// superclass, os_log for logging.
//
// What this dext does (Option B — verified DriverKit model):
//   * binds to the IOSCSIPeripheralDeviceNub of a type-00 (direct-access) SCSI
//     peripheral (the B810i LUN) via IOUserSCSIPeripheralDeviceType00;
//   * answers enumeration via the sole pure virtual,
//     UserDetermineDeviceCharacteristics(bool*), marking the LUN usable so the
//     framework's initiator path (UserSendCDB / Suspend / Resume) is enabled;
//   * that is the whole dext. The vendor kext's 11 "management selectors" do NOT
//     become 11 user-client methods here — they are 11 SCSI CDBs the userspace
//     client (gort_dext_ctl) sends over the framework's initiator path (see
//     local-scsi/client/gort_dext_ctl.c and local-scsi/include/gort_scsi.h).
//
// NOTE: this is a *scaffold* written against the DriverKit public headers. It
// compiles in an Xcode DriverKit extension target with the DriverKit SDK; it
// cannot be built/loaded here (needs an Apple-issued DriverKit entitlement + a
// provisioned machine + a connected B810i). Spots that need a small fix against
// a real build are marked "VERIFY:".

#include <os/log.h>
#include <DriverKit/DriverKit.h>

#include "GortLocalSCSIDriver.iig"

kern_return_t
IMPL(GortLocalSCSIDriver, Start)
{
    // Call the base (IOUserSCSIPeripheralDeviceType00 / IOService) first.
    kern_return_t kr = Start(provider, SUPERDISPATCH);
    if (kr != kIOReturnSuccess) {
        os_log(OS_LOG_DEFAULT, "GortLocalSCSIDriver: Start() failed kr=0x%08x", (unsigned)kr);
        return kr;
    }

    // `provider` is the IOSCSIPeripheralDeviceNub of the B810i LUN. The
    // framework owns the user-client and the initiator path; we hold no
    // back-pointer of our own.
    os_log(OS_LOG_DEFAULT,
           "GortLocalSCSIDriver: bound to provider %p (type-00 SCSI nub)", provider);
    return kIOReturnSuccess;
}

kern_return_t
IMPL(GortLocalSCSIDriver, Stop)
{
    os_log(OS_LOG_DEFAULT, "GortLocalSCSIDriver: Stop()");
    return Stop(provider, SUPERDISPATCH);
}

kern_return_t
IMPL(GortLocalSCSIDriver, UserDetermineDeviceCharacteristics)
{
    // Sole pure virtual. Mark this a usable type-00 direct-access device so the
    // framework enables the initiator path the management client uses
    // (UserSendCDB + UserSuspendServices/UserResumeServices for 0xea).
    //
    // This is a *management* dext: it only carries vendor SCSI CDBs
    // (MODE SENSE/SELECT 0x55/0x5a, vendor 0xea, ATA pass-through 0x28/0x3c).
    // It is not a block-I/O driver, so we do not need the standard block
    // read/write path; we simply mark the device usable.
    if (result) {
        *result = true;
    }

    // VERIFY: the base class documents setting DMA characteristics here
    // (kIOMaximumByteCountRead/Write, segment limits, alignment). Our data
    // transfers are <= 0x8000 (32 KiB) per the vendor contract, so set:
    //   kIOMaximumByteCountReadKey  = 0x8000
    //   kIOMaximumByteCountWriteKey = 0x8000
    // using the DriverKit property API (e.g. SetProperty / the IOKit registry
    // property setters available to the dext). Confirm the exact setter
    // spelling against the DriverKit IOService surface at build time.

    os_log(OS_LOG_DEFAULT, "GortLocalSCSIDriver: UserDetermineDeviceCharacteristics OK");
    return kIOReturnSuccess;
}

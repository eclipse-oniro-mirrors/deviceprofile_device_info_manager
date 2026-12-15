/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "device_profile_manager_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <fuzzer/FuzzedDataProvider.h>
#include <string>

#include "device_profile_manager.h"
#include "trusted_device_info.h"

namespace OHOS {
namespace DistributedDeviceProfile {
namespace {
    constexpr size_t MIN_DATA_SIZE = 10;
    constexpr size_t MAX_STRING_LEN = 256;
    constexpr uint32_t OPERATION_COUNT = 30;
    constexpr int32_t MAX_AUTH_FORM = 1283;
    constexpr uint16_t MAX_DEVICE_TYPE_ID = 65535;
    constexpr int32_t MAX_OS_TYPE = 100;
    constexpr int32_t MAX_USER_ID = 100000;
    constexpr int32_t INVALID_USER_ID = -1;

    // Device/user event callbacks reached through DMAdapter and
    // MultiUserManager rather than the IPC stub.
    enum DeviceProfileEvent : uint8_t {
        EVENT_DEVICE_ONLINE = 0,
        EVENT_USER_CHANGE,
        EVENT_DELETE_REMOVED_USER_DATA,
        EVENT_RE_INIT,
        EVENT_COUNT,
    };

    std::string ConsumeRandomString(FuzzedDataProvider& fdp, size_t maxLen = MAX_STRING_LEN)
    {
        size_t len = fdp.ConsumeIntegralInRange<size_t>(0, maxLen);
        return fdp.ConsumeRandomLengthString(len);
    }

    TrustedDeviceInfo CreateTrustedDeviceInfo(FuzzedDataProvider& fdp)
    {
        TrustedDeviceInfo info;
        info.SetNetworkId(ConsumeRandomString(fdp));
        info.SetAuthForm(fdp.ConsumeIntegralInRange<int32_t>(0, MAX_AUTH_FORM));
        info.SetDeviceTypeId(fdp.ConsumeIntegralInRange<uint16_t>(0, MAX_DEVICE_TYPE_ID));
        info.SetOsVersion(ConsumeRandomString(fdp));
        info.SetOsType(fdp.ConsumeIntegralInRange<int32_t>(0, MAX_OS_TYPE));
        info.SetUdid(ConsumeRandomString(fdp));
        info.SetUuid(ConsumeRandomString(fdp));
        return info;
    }

    // DMAdapter device-online callback entry: DeviceProfileManager::OnDeviceOnline.
    void FuzzOnDeviceOnline(FuzzedDataProvider& fdp)
    {
        TrustedDeviceInfo info = CreateTrustedDeviceInfo(fdp);
        DeviceProfileManager::GetInstance().OnDeviceOnline(info);
    }

    // MultiUserManager foreground-user switch callback entry.
    void FuzzOnUserChange(FuzzedDataProvider& fdp)
    {
        int32_t lastUserId = fdp.ConsumeIntegralInRange<int32_t>(INVALID_USER_ID, MAX_USER_ID);
        int32_t curUserId = fdp.ConsumeIntegralInRange<int32_t>(INVALID_USER_ID, MAX_USER_ID);
        DeviceProfileManager::GetInstance().OnUserChange(lastUserId, curUserId);
    }

    // Removed-user data cleanup triggered by the multi-user event path.
    void FuzzDeleteRemovedUserData(FuzzedDataProvider& fdp)
    {
        int32_t userId = fdp.ConsumeIntegralInRange<int32_t>(INVALID_USER_ID, MAX_USER_ID);
        DeviceProfileManager::GetInstance().DeleteRemovedUserData(userId);
    }

    // Re-initialization after the service/user environment is rebuilt.
    void FuzzReInit(FuzzedDataProvider& /*fdp*/)
    {
        DeviceProfileManager::GetInstance().ReInit();
    }

    using EventHandler = void (*)(FuzzedDataProvider& fdp);

    constexpr EventHandler EVENT_HANDLERS[EVENT_COUNT] = {
        FuzzOnDeviceOnline,
        FuzzOnUserChange,
        FuzzDeleteRemovedUserData,
        FuzzReInit,
    };
}

void DeviceProfileManagerFuzzer::FuzzDeviceProfileManager(const uint8_t* data, size_t size)
{
    if (size < MIN_DATA_SIZE) {
        return;
    }

    FuzzedDataProvider fdp(data, size);

    DeviceProfileManager::GetInstance().Init();

    uint32_t operationCount = fdp.ConsumeIntegralInRange<uint32_t>(1, OPERATION_COUNT);
    for (uint32_t i = 0; i < operationCount && fdp.remaining_bytes() > MIN_DATA_SIZE; i++) {
        uint8_t operation = fdp.ConsumeIntegral<uint8_t>() % EVENT_COUNT;
        EVENT_HANDLERS[operation](fdp);
    }

    DeviceProfileManager::GetInstance().UnInit();
}
} // namespace DistributedDeviceProfile
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    OHOS::DistributedDeviceProfile::DeviceProfileManagerFuzzer::FuzzDeviceProfileManager(data, size);
    return 0;
}

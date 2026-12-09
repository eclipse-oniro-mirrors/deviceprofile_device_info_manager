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

#include "profile_cache_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <fuzzer/FuzzedDataProvider.h>
#include <string>
#include <vector>

#include "profile_cache.h"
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
    constexpr int32_t TRUSTED_DEVICE_BATCH_SIZE = 5;

    // Cross-component callbacks reached through device state changes rather
    // than the IPC stub, so they are not covered by deviceprofilestub_fuzzer.
    enum ProfileCacheCallback : uint8_t {
        CALLBACK_NODE_ONLINE = 0,
        CALLBACK_NODE_OFFLINE,
        CALLBACK_NETWORK_ID_LOOKUP,
        CALLBACK_ADD_TRUSTED_DEVICES,
        CALLBACK_COUNT,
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

    // DMAdapter device-online callback entry: ProfileCache::OnNodeOnline.
    void FuzzNodeOnline(FuzzedDataProvider& fdp)
    {
        TrustedDeviceInfo info = CreateTrustedDeviceInfo(fdp);
        ProfileCache::GetInstance().OnNodeOnline(info);
    }

    // DMAdapter device-offline callback entry: ProfileCache::OnNodeOffline.
    void FuzzNodeOffline(FuzzedDataProvider& fdp)
    {
        std::string networkId = ConsumeRandomString(fdp);
        ProfileCache::GetInstance().OnNodeOffline(networkId);
    }

    // Network/udid mapping helpers exercised along the device callback path.
    void FuzzNetworkIdLookup(FuzzedDataProvider& fdp)
    {
        std::string udid = ConsumeRandomString(fdp);
        std::string outNetworkId;
        ProfileCache::GetInstance().GetNetWorkIdByUdid(udid, outNetworkId);

        std::string networkId = ConsumeRandomString(fdp);
        std::string outUdid;
        ProfileCache::GetInstance().GetUdidByNetWorkId(networkId, outUdid);
    }

    // Trusted device batch sync driven by cross-component device events.
    void FuzzAddTrustedDevices(FuzzedDataProvider& fdp)
    {
        std::vector<TrustedDeviceInfo> deviceInfos;
        for (int32_t i = 0; i < TRUSTED_DEVICE_BATCH_SIZE; i++) {
            deviceInfos.push_back(CreateTrustedDeviceInfo(fdp));
        }
        ProfileCache::GetInstance().AddAllTrustedDevices(deviceInfos);
    }

    using CallbackHandler = void (*)(FuzzedDataProvider& fdp);

    constexpr CallbackHandler CALLBACK_HANDLERS[CALLBACK_COUNT] = {
        FuzzNodeOnline,
        FuzzNodeOffline,
        FuzzNetworkIdLookup,
        FuzzAddTrustedDevices,
    };
}

void ProfileCacheFuzzer::FuzzProfileCache(const uint8_t* data, size_t size)
{
    if (size < MIN_DATA_SIZE) {
        return;
    }

    FuzzedDataProvider fdp(data, size);

    ProfileCache::GetInstance().Init();

    uint32_t operationCount = fdp.ConsumeIntegralInRange<uint32_t>(1, OPERATION_COUNT);
    for (uint32_t i = 0; i < operationCount && fdp.remaining_bytes() > MIN_DATA_SIZE; i++) {
        uint8_t operation = fdp.ConsumeIntegral<uint8_t>() % CALLBACK_COUNT;
        CALLBACK_HANDLERS[operation](fdp);
    }

    ProfileCache::GetInstance().UnInit();
}
} // namespace DistributedDeviceProfile
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    OHOS::DistributedDeviceProfile::ProfileCacheFuzzer::FuzzProfileCache(data, size);
    return 0;
}

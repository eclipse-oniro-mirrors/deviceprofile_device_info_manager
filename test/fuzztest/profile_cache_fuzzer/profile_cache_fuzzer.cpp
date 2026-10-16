/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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
#include <unordered_map>
#include <tuple>
#include <iterator>

#include "profile_cache.h"
#include "device_profile.h"
#include "service_profile.h"
#include "characteristic_profile.h"
#include "trusted_device_info.h"
#include "distributed_device_profile_constants.h"
#include "distributed_device_profile_enums.h"

namespace OHOS {
namespace DistributedDeviceProfile {
namespace {
    constexpr size_t MIN_DATA_SIZE = 10;
    constexpr size_t MAX_STRING_LEN = 256;
    constexpr uint32_t OPERATION_COUNT = 30;

    // Upper bounds of the fuzz data consumed to build profile objects.
    constexpr int64_t MAX_STORAGE_CAPABILITY = 5368709120LL;
    constexpr int32_t MAX_OS_API_LEVEL = 10000;
    constexpr int32_t MAX_PROFILE_ID = 10000;
    constexpr int32_t MAX_OS_TYPE = 100;
    constexpr int32_t MAX_PROTOCOL_TYPE = 100;
    constexpr int32_t MAX_SETUP_TYPE = 10;
    constexpr int32_t MAX_AUTH_FORM = 1283;
    constexpr uint16_t MAX_DEVICE_TYPE_ID = 65535;
    constexpr int32_t MAX_USER_ID = 100000;
    constexpr int32_t INVALID_USER_ID = -1;

    // Sizes of the profile batches built from the fuzz data.
    constexpr int32_t STATIC_CHAR_PROFILE_BATCH_SIZE = 5;
    constexpr int32_t SWITCH_CHAR_PROFILE_BATCH_SIZE = 3;
    constexpr int32_t TRUSTED_DEVICE_BATCH_SIZE = 5;

    // Bounds of fuzz data consumed by device filter / service name queries.
    constexpr int32_t MAX_DEVICE_FILTER_COUNT = 10;
    constexpr int32_t INVALID_SERVICE_NAME_POS = -1;
    constexpr int32_t MAX_SERVICE_NAME_POS = 10;

    // Fuzz operation selectors consumed from the fuzz data.
    enum ProfileCacheOperation : uint8_t {
        PROFILE_CACHE_OP_DEVICE_PROFILE = 0,
        PROFILE_CACHE_OP_SERVICE_PROFILE,
        PROFILE_CACHE_OP_CHAR_PROFILE,
        PROFILE_CACHE_OP_STATIC_CHAR_PROFILE,
        PROFILE_CACHE_OP_SWITCH,
        PROFILE_CACHE_OP_DEVICE_NETWORK,
        PROFILE_CACHE_OP_DEVICE_FILTER,
        PROFILE_CACHE_OP_SERVICE_NAME,
        PROFILE_CACHE_OP_LOCAL_INFO,
        PROFILE_CACHE_OP_REFRESH_CACHE,
        PROFILE_CACHE_OP_COUNT,
    };

    std::string ConsumeRandomString(FuzzedDataProvider& fdp, size_t maxLen = MAX_STRING_LEN)
    {
        size_t len = fdp.ConsumeIntegralInRange<size_t>(0, maxLen);
        return fdp.ConsumeRandomLengthString(len);
    }

    DeviceProfile CreateDeviceProfile(FuzzedDataProvider& fdp)
    {
        DeviceProfile profile;
        profile.SetDeviceId(ConsumeRandomString(fdp));
        profile.SetDeviceName(ConsumeRandomString(fdp));
        profile.SetManufactureName(ConsumeRandomString(fdp));
        profile.SetDeviceModel(ConsumeRandomString(fdp));
        profile.SetStorageCapability(fdp.ConsumeIntegralInRange<int64_t>(0, MAX_STORAGE_CAPABILITY));
        profile.SetOsSysCap(ConsumeRandomString(fdp));
        profile.SetOsApiLevel(fdp.ConsumeIntegralInRange<int32_t>(0, MAX_OS_API_LEVEL));
        profile.SetOsVersion(ConsumeRandomString(fdp));
        profile.SetOsType(fdp.ConsumeIntegralInRange<int32_t>(0, MAX_OS_TYPE));
        profile.SetIsMultiUser(fdp.ConsumeBool());
        profile.SetUserId(fdp.ConsumeIntegralInRange<int32_t>(INVALID_USER_ID, MAX_USER_ID));
        profile.SetId(fdp.ConsumeIntegralInRange<int32_t>(0, MAX_PROFILE_ID));
        profile.SetDevType(ConsumeRandomString(fdp));
        profile.SetManu(ConsumeRandomString(fdp));
        profile.SetSn(ConsumeRandomString(fdp));
        profile.SetProductId(ConsumeRandomString(fdp));
        profile.SetProductName(ConsumeRandomString(fdp));
        profile.SetSubProductId(ConsumeRandomString(fdp));
        profile.SetHiv(ConsumeRandomString(fdp));
        profile.SetMac(ConsumeRandomString(fdp));
        profile.SetFwv(ConsumeRandomString(fdp));
        profile.SetHwv(ConsumeRandomString(fdp));
        profile.SetSwv(ConsumeRandomString(fdp));
        profile.SetProtType(fdp.ConsumeIntegralInRange<int32_t>(0, MAX_PROTOCOL_TYPE));
        profile.SetWiseUserId(ConsumeRandomString(fdp));
        profile.SetWiseDeviceId(ConsumeRandomString(fdp));
        profile.SetRegisterTime(ConsumeRandomString(fdp));
        profile.SetModifyTime(ConsumeRandomString(fdp));
        profile.SetShareTime(ConsumeRandomString(fdp));
        profile.SetAccountId(ConsumeRandomString(fdp));
        profile.SetBleMac(ConsumeRandomString(fdp));
        profile.SetBrMac(ConsumeRandomString(fdp));
        profile.SetSleMac(ConsumeRandomString(fdp));
        profile.SetSetupType(fdp.ConsumeIntegralInRange<int32_t>(0, MAX_SETUP_TYPE));
        profile.SetInternalModel(ConsumeRandomString(fdp));
        return profile;
    }

    ServiceProfile CreateServiceProfile(FuzzedDataProvider& fdp)
    {
        std::string deviceId = ConsumeRandomString(fdp);
        std::string serviceName = ConsumeRandomString(fdp);
        std::string serviceType = ConsumeRandomString(fdp);
        ServiceProfile profile(deviceId, serviceName, serviceType);
        profile.SetIsMultiUser(fdp.ConsumeBool());
        profile.SetUserId(fdp.ConsumeIntegralInRange<int32_t>(INVALID_USER_ID, MAX_USER_ID));
        return profile;
    }

    CharacteristicProfile CreateCharacteristicProfile(FuzzedDataProvider& fdp)
    {
        std::string deviceId = ConsumeRandomString(fdp);
        std::string serviceName = ConsumeRandomString(fdp);
        std::string charKey = ConsumeRandomString(fdp);
        std::string charValue = ConsumeRandomString(fdp);
        CharacteristicProfile profile(deviceId, serviceName, charKey, charValue);
        profile.SetIsMultiUser(fdp.ConsumeBool());
        profile.SetUserId(fdp.ConsumeIntegralInRange<int32_t>(INVALID_USER_ID, MAX_USER_ID));
        return profile;
    }

    CharacteristicProfile CreateSwitchCharacteristicProfile(FuzzedDataProvider& fdp, const std::string& serviceName)
    {
        std::string deviceId = ConsumeRandomString(fdp);
        std::string charKey = "SwitchStatus";
        std::string charValue = fdp.ConsumeBool() ? "1" : "0";
        CharacteristicProfile profile(deviceId, serviceName, charKey, charValue);
        profile.SetIsMultiUser(fdp.ConsumeBool());
        profile.SetUserId(fdp.ConsumeIntegralInRange<int32_t>(INVALID_USER_ID, MAX_USER_ID));
        return profile;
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

    void FuzzDeviceProfileOperations(FuzzedDataProvider& fdp)
    {
        DeviceProfile profile = CreateDeviceProfile(fdp);
        ProfileCache::GetInstance().AddDeviceProfile(profile);
        ProfileCache::GetInstance().IsDeviceProfileExist(profile);

        DeviceProfile outProfile;
        ProfileCache::GetInstance().GetDeviceProfile(profile.GetDeviceId(), outProfile);
        ProfileCache::GetInstance().DeleteDeviceProfile(profile.GetDeviceId());
    }

    void FuzzServiceProfileOperations(FuzzedDataProvider& fdp)
    {
        ServiceProfile profile = CreateServiceProfile(fdp);
        ProfileCache::GetInstance().AddServiceProfile(profile);
        ProfileCache::GetInstance().IsServiceProfileExist(profile);

        ServiceProfile outProfile;
        ProfileCache::GetInstance().GetServiceProfile(profile.GetDeviceId(), profile.GetServiceName(), outProfile);
        ProfileCache::GetInstance().DeleteServiceProfile(profile.GetDeviceId(), profile.GetServiceName());
    }

    void FuzzCharProfileOperations(FuzzedDataProvider& fdp)
    {
        CharacteristicProfile profile = CreateCharacteristicProfile(fdp);
        ProfileCache::GetInstance().AddCharProfile(profile);
        ProfileCache::GetInstance().IsCharProfileExist(profile);

        CharacteristicProfile outProfile;
        ProfileCache::GetInstance().GetCharacteristicProfile(
            profile.GetDeviceId(), profile.GetServiceName(), profile.GetCharacteristicKey(), outProfile);
        ProfileCache::GetInstance().DeleteCharProfile(
            profile.GetDeviceId(), profile.GetServiceName(), profile.GetCharacteristicKey());
    }

    void FuzzStaticCharProfileOperations(FuzzedDataProvider& fdp)
    {
        CharacteristicProfile profile = CreateCharacteristicProfile(fdp);
        ProfileCache::GetInstance().AddStaticCharProfile(profile);

        CharacteristicProfile outProfile;
        ProfileCache::GetInstance().GetStaticCharacteristicProfile(
            profile.GetDeviceId(), profile.GetServiceName(), profile.GetCharacteristicKey(), outProfile);

        std::unordered_map<std::string, CharacteristicProfile> profiles;
        for (int32_t i = 0; i < STATIC_CHAR_PROFILE_BATCH_SIZE; i++) {
            CharacteristicProfile p = CreateCharacteristicProfile(fdp);
            std::string key = p.GetDeviceId() + "#" + p.GetServiceName() + "#" + p.GetCharacteristicKey();
            profiles[key] = p;
        }
        ProfileCache::GetInstance().AddStaticCharProfileBatch(profiles);
    }

    void FuzzSwitchOperations(FuzzedDataProvider& fdp)
    {
        uint32_t switchValue = ProfileCache::GetInstance().GetSwitch();

        uint32_t outSwitch = 0;
        std::vector<CharacteristicProfile> charProfiles;
        for (int32_t i = 0; i < SWITCH_CHAR_PROFILE_BATCH_SIZE; i++) {
            auto it = SWITCH_SERVICE_MAP.begin();
            std::advance(it, fdp.ConsumeIntegralInRange<size_t>(0, SWITCH_SERVICE_MAP.size() - 1));
            charProfiles.push_back(CreateSwitchCharacteristicProfile(fdp, it->first));
        }
        ProfileCache::GetInstance().SetSwitchByProfileBatch(charProfiles, SWITCH_SERVICE_MAP, outSwitch);

        if (!SWITCH_SERVICE_MAP.empty()) {
            auto it = SWITCH_SERVICE_MAP.begin();
            std::advance(it, fdp.ConsumeIntegralInRange<size_t>(0, SWITCH_SERVICE_MAP.size() - 1));
            CharacteristicProfile switchProfile = CreateSwitchCharacteristicProfile(fdp, it->first);
            ProfileCache::GetInstance().SetSwitchByProfile(switchProfile, SWITCH_SERVICE_MAP, outSwitch);
            ProfileCache::GetInstance().IsSwitchValid(switchProfile, SWITCH_SERVICE_MAP, "PUT");
            ProfileCache::GetInstance().IsSwitchValid(switchProfile, SWITCH_SERVICE_MAP, "GET");
            ProfileCache::GetInstance().SetSwitchProfile(switchProfile, switchValue);
        }

        ProfileCache::GetInstance().SetCurSwitch(fdp.ConsumeIntegral<uint32_t>());
    }

    void FuzzDeviceNetworkOperations(FuzzedDataProvider& fdp)
    {
        TrustedDeviceInfo info = CreateTrustedDeviceInfo(fdp);
        ProfileCache::GetInstance().OnNodeOnline(info);

        std::string networkId = ConsumeRandomString(fdp);
        ProfileCache::GetInstance().OnNodeOffline(networkId);

        std::string udid = ConsumeRandomString(fdp);
        std::string outNetworkId;
        ProfileCache::GetInstance().GetNetWorkIdByUdid(udid, outNetworkId);

        std::string outUdid;
        ProfileCache::GetInstance().GetUdidByNetWorkId(networkId, outUdid);

        std::vector<TrustedDeviceInfo> deviceInfos;
        for (int32_t i = 0; i < TRUSTED_DEVICE_BATCH_SIZE; i++) {
            deviceInfos.push_back(CreateTrustedDeviceInfo(fdp));
        }
        ProfileCache::GetInstance().AddAllTrustedDevices(deviceInfos);
    }

    void FuzzDeviceFilterOperations(FuzzedDataProvider& fdp)
    {
        std::vector<std::string> deviceList;
        int32_t count = fdp.ConsumeIntegralInRange<int32_t>(1, MAX_DEVICE_FILTER_COUNT);
        for (int32_t i = 0; i < count; i++) {
            std::string deviceId = ConsumeRandomString(fdp);
            // FilterAndGroupOnlineDevices requires non-empty deviceId
            if (!deviceId.empty()) {
                deviceList.push_back(deviceId);
            }
        }
        std::vector<std::string> ohBasedDevices;
        std::vector<std::tuple<std::string, std::string, bool>> notOHBasedDevices;
        // Only call if deviceList is not empty
        if (!deviceList.empty()) {
            ProfileCache::GetInstance().FilterAndGroupOnlineDevices(deviceList, ohBasedDevices, notOHBasedDevices);
        }

        ProfileCache::GetInstance().IsDeviceOnline();
    }

    void FuzzServiceNameOperations(FuzzedDataProvider& fdp)
    {
        int32_t pos = fdp.ConsumeIntegralInRange<int32_t>(INVALID_SERVICE_NAME_POS, MAX_SERVICE_NAME_POS);
        std::string serviceName;
        ProfileCache::GetInstance().GetServiceNameByPos(pos, SWITCH_SERVICE_MAP, serviceName);

        std::string charProfileKey = ConsumeRandomString(fdp);
        CharacteristicProfile switchProfile;
        ProfileCache::GetInstance().GetSwitchProfilesByServiceName(charProfileKey, switchProfile);

        std::string charKey = ConsumeRandomString(fdp);
        ProfileCache::GetInstance().IsCharProfileKeyExist(charKey);
    }

    void FuzzLocalInfoOperations(FuzzedDataProvider& fdp)
    {
        ProfileCache::GetInstance().GetLocalUdid();
        ProfileCache::GetInstance().GetLocalNetworkId();
        ProfileCache::GetInstance().GetLocalUuid();
        ProfileCache::GetInstance().GetLocalAccountId();
    }

    void FuzzRefreshProfileCache(FuzzedDataProvider& /*fdp*/)
    {
        ProfileCache::GetInstance().RefreshProfileCache();
    }

    using ProfileCacheOperationHandler = void (*)(FuzzedDataProvider& fdp);

    constexpr ProfileCacheOperationHandler PROFILE_CACHE_OP_HANDLERS[PROFILE_CACHE_OP_COUNT] = {
        FuzzDeviceProfileOperations,
        FuzzServiceProfileOperations,
        FuzzCharProfileOperations,
        FuzzStaticCharProfileOperations,
        FuzzSwitchOperations,
        FuzzDeviceNetworkOperations,
        FuzzDeviceFilterOperations,
        FuzzServiceNameOperations,
        FuzzLocalInfoOperations,
        FuzzRefreshProfileCache,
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
        uint8_t operation = fdp.ConsumeIntegral<uint8_t>() % PROFILE_CACHE_OP_COUNT;
        PROFILE_CACHE_OP_HANDLERS[operation](fdp);
    }

    ProfileCache::GetInstance().UnInit();
}
}
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    OHOS::DistributedDeviceProfile::ProfileCacheFuzzer::FuzzProfileCache(data, size);
    return 0;
}

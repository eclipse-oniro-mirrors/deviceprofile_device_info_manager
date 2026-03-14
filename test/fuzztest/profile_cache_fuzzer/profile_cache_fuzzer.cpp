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

#include <stddef.h>
#include <stdint.h>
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
        profile.SetStorageCapability(fdp.ConsumeIntegralInRange<int64_t>(0, 5368709120));
        profile.SetOsSysCap(ConsumeRandomString(fdp));
        profile.SetOsApiLevel(fdp.ConsumeIntegralInRange<int32_t>(0, 10000));
        profile.SetOsVersion(ConsumeRandomString(fdp));
        profile.SetOsType(fdp.ConsumeIntegralInRange<int32_t>(0, 100));
        profile.SetIsMultiUser(fdp.ConsumeBool());
        profile.SetUserId(fdp.ConsumeIntegralInRange<int32_t>(-1, 100000));
        profile.SetId(fdp.ConsumeIntegralInRange<int32_t>(0, 10000));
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
        profile.SetProtType(fdp.ConsumeIntegralInRange<int32_t>(0, 100));
        profile.SetWiseUserId(ConsumeRandomString(fdp));
        profile.SetWiseDeviceId(ConsumeRandomString(fdp));
        profile.SetRegisterTime(ConsumeRandomString(fdp));
        profile.SetModifyTime(ConsumeRandomString(fdp));
        profile.SetShareTime(ConsumeRandomString(fdp));
        profile.SetAccountId(ConsumeRandomString(fdp));
        profile.SetBleMac(ConsumeRandomString(fdp));
        profile.SetBrMac(ConsumeRandomString(fdp));
        profile.SetSleMac(ConsumeRandomString(fdp));
        profile.SetSetupType(fdp.ConsumeIntegralInRange<int32_t>(0, 10));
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
        profile.SetUserId(fdp.ConsumeIntegralInRange<int32_t>(-1, 100000));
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
        profile.SetUserId(fdp.ConsumeIntegralInRange<int32_t>(-1, 100000));
        return profile;
    }

    CharacteristicProfile CreateSwitchCharacteristicProfile(FuzzedDataProvider& fdp, const std::string& serviceName)
    {
        std::string deviceId = ConsumeRandomString(fdp);
        std::string charKey = "SwitchStatus";
        std::string charValue = fdp.ConsumeBool() ? "1" : "0";
        CharacteristicProfile profile(deviceId, serviceName, charKey, charValue);
        profile.SetIsMultiUser(fdp.ConsumeBool());
        profile.SetUserId(fdp.ConsumeIntegralInRange<int32_t>(-1, 100000));
        return profile;
    }

    TrustedDeviceInfo CreateTrustedDeviceInfo(FuzzedDataProvider& fdp)
    {
        TrustedDeviceInfo info;
        info.SetNetworkId(ConsumeRandomString(fdp));
        info.SetAuthForm(fdp.ConsumeIntegralInRange<int32_t>(0, 1283));
        info.SetDeviceTypeId(fdp.ConsumeIntegralInRange<uint16_t>(0, 65535));
        info.SetOsVersion(ConsumeRandomString(fdp));
        info.SetOsType(fdp.ConsumeIntegralInRange<int32_t>(0, 100));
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
        for (int i = 0; i < 5; i++) {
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
        for (int i = 0; i < 3; i++) {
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
        for (int i = 0; i < 5; i++) {
            deviceInfos.push_back(CreateTrustedDeviceInfo(fdp));
        }
        ProfileCache::GetInstance().AddAllTrustedDevices(deviceInfos);
    }

    void FuzzDeviceFilterOperations(FuzzedDataProvider& fdp)
    {
        std::vector<std::string> deviceList;
        int count = fdp.ConsumeIntegralInRange<int>(1, 10);
        for (int i = 0; i < count; i++) {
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
        int32_t pos = fdp.ConsumeIntegralInRange<int32_t>(-1, 10);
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
        uint8_t operation = fdp.ConsumeIntegral<uint8_t>() % 10;
        
        switch (operation) {
            case 0:
                FuzzDeviceProfileOperations(fdp);
                break;
            case 1:
                FuzzServiceProfileOperations(fdp);
                break;
            case 2:
                FuzzCharProfileOperations(fdp);
                break;
            case 3:
                FuzzStaticCharProfileOperations(fdp);
                break;
            case 4:
                FuzzSwitchOperations(fdp);
                break;
            case 5:
                FuzzDeviceNetworkOperations(fdp);
                break;
            case 6:
                FuzzDeviceFilterOperations(fdp);
                break;
            case 7:
                FuzzServiceNameOperations(fdp);
                break;
            case 8:
                FuzzLocalInfoOperations(fdp);
                break;
            case 9:
                ProfileCache::GetInstance().RefreshProfileCache();
                break;
            default:
                break;
        }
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

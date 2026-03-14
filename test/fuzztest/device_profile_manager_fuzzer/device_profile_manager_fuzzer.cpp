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

#include "device_profile_manager_fuzzer.h"

#include <stddef.h>
#include <stdint.h>
#include <fuzzer/FuzzedDataProvider.h>
#include <string>
#include <vector>

#include "device_profile_manager.h"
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
    constexpr int32_t DEFAULT_USER_ID = 0;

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

    void FuzzPutDeviceProfile(FuzzedDataProvider& fdp)
    {
        DeviceProfile profile = CreateDeviceProfile(fdp);
        DeviceProfileManager::GetInstance().PutDeviceProfile(profile);
    }

    void FuzzPutServiceProfile(FuzzedDataProvider& fdp)
    {
        ServiceProfile profile = CreateServiceProfile(fdp);
        DeviceProfileManager::GetInstance().PutServiceProfile(profile);
    }

    void FuzzPutServiceProfileBatch(FuzzedDataProvider& fdp)
    {
        std::vector<ServiceProfile> profiles;
        int count = fdp.ConsumeIntegralInRange<int>(1, 5);
        for (int i = 0; i < count; i++) {
            profiles.push_back(CreateServiceProfile(fdp));
        }
        DeviceProfileManager::GetInstance().PutServiceProfileBatch(profiles);
    }

    void FuzzPutCharacteristicProfile(FuzzedDataProvider& fdp)
    {
        CharacteristicProfile profile = CreateCharacteristicProfile(fdp);
        DeviceProfileManager::GetInstance().PutCharacteristicProfile(profile);
    }

    void FuzzPutCharacteristicProfileBatch(FuzzedDataProvider& fdp)
    {
        std::vector<CharacteristicProfile> profiles;
        int count = fdp.ConsumeIntegralInRange<int>(1, 5);
        for (int i = 0; i < count; i++) {
            profiles.push_back(CreateCharacteristicProfile(fdp));
        }
        DeviceProfileManager::GetInstance().PutCharacteristicProfileBatch(profiles);
    }

    void FuzzGetDeviceProfile(FuzzedDataProvider& fdp)
    {
        std::string deviceId = ConsumeRandomString(fdp);
        DeviceProfile profile;
        DeviceProfileManager::GetInstance().GetDeviceProfile(deviceId, profile);
    }

    void FuzzGetServiceProfile(FuzzedDataProvider& fdp)
    {
        std::string deviceId = ConsumeRandomString(fdp);
        std::string serviceName = ConsumeRandomString(fdp);
        ServiceProfile profile;
        DeviceProfileManager::GetInstance().GetServiceProfile(deviceId, serviceName, profile);
    }

    void FuzzGetCharacteristicProfile(FuzzedDataProvider& fdp)
    {
        std::string deviceId = ConsumeRandomString(fdp);
        std::string serviceName = ConsumeRandomString(fdp);
        std::string charKey = ConsumeRandomString(fdp);
        CharacteristicProfile profile;
        DeviceProfileManager::GetInstance().GetCharacteristicProfile(deviceId, serviceName, charKey, profile);
    }

    void FuzzDeleteServiceProfile(FuzzedDataProvider& fdp)
    {
        std::string deviceId = ConsumeRandomString(fdp);
        std::string serviceName = ConsumeRandomString(fdp);
        bool isMultiUser = fdp.ConsumeBool();
        int32_t userId = fdp.ConsumeIntegralInRange<int32_t>(-1, 100000);
        DeviceProfileManager::GetInstance().DeleteServiceProfile(deviceId, serviceName, isMultiUser, userId);
    }

    void FuzzDeleteCharacteristicProfile(FuzzedDataProvider& fdp)
    {
        std::string deviceId = ConsumeRandomString(fdp);
        std::string serviceName = ConsumeRandomString(fdp);
        std::string charKey = ConsumeRandomString(fdp);
        bool isMultiUser = fdp.ConsumeBool();
        int32_t userId = fdp.ConsumeIntegralInRange<int32_t>(-1, 100000);
        DeviceProfileManager::GetInstance().DeleteCharacteristicProfile(deviceId, serviceName, charKey, isMultiUser, userId);
    }

    void FuzzGetAllProfiles(FuzzedDataProvider& fdp)
    {
        std::vector<DeviceProfile> deviceProfiles;
        DeviceProfileManager::GetInstance().GetAllDeviceProfile(deviceProfiles);

        std::vector<ServiceProfile> serviceProfiles;
        DeviceProfileManager::GetInstance().GetAllServiceProfile(serviceProfiles);

        std::vector<CharacteristicProfile> charProfiles;
        DeviceProfileManager::GetInstance().GetAllCharacteristicProfile(charProfiles);
    }

    void FuzzFirstInitDB(FuzzedDataProvider& fdp)
    {
        DeviceProfileManager::GetInstance().IsFirstInitDB();
        if (fdp.ConsumeBool()) {
            DeviceProfileManager::GetInstance().ResetFirst();
        }
    }

    void FuzzOnDeviceOnline(FuzzedDataProvider& fdp)
    {
        TrustedDeviceInfo info = CreateTrustedDeviceInfo(fdp);
        DeviceProfileManager::GetInstance().OnDeviceOnline(info);
    }

    void FuzzOnUserChange(FuzzedDataProvider& fdp)
    {
        int32_t lastUserId = fdp.ConsumeIntegralInRange<int32_t>(-1, 100000);
        int32_t curUserId = fdp.ConsumeIntegralInRange<int32_t>(-1, 100000);
        DeviceProfileManager::GetInstance().OnUserChange(lastUserId, curUserId);
    }

    void FuzzReInit(FuzzedDataProvider& fdp)
    {
        DeviceProfileManager::GetInstance().ReInit();
    }

    void FuzzDeleteRemovedUserData(FuzzedDataProvider& fdp)
    {
        int32_t userId = fdp.ConsumeIntegralInRange<int32_t>(-1, 100000);
        DeviceProfileManager::GetInstance().DeleteRemovedUserData(userId);
    }
}

void DeviceProfileManagerFuzzer::FuzzDeviceProfileManager(const uint8_t* data, size_t size)
{
    if (size < MIN_DATA_SIZE) {
        return;
    }

    FuzzedDataProvider fdp(data, size);

    // Initialize the manager
    DeviceProfileManager::GetInstance().Init();

    uint32_t operationCount = fdp.ConsumeIntegralInRange<uint32_t>(1, OPERATION_COUNT);

    for (uint32_t i = 0; i < operationCount && fdp.remaining_bytes() > MIN_DATA_SIZE; i++) {
        uint8_t operation = fdp.ConsumeIntegral<uint8_t>() % 16;

        switch (operation) {
            case 0:
                FuzzPutDeviceProfile(fdp);
                break;
            case 1:
                FuzzPutServiceProfile(fdp);
                break;
            case 2:
                FuzzPutServiceProfileBatch(fdp);
                break;
            case 3:
                FuzzPutCharacteristicProfile(fdp);
                break;
            case 4:
                FuzzPutCharacteristicProfileBatch(fdp);
                break;
            case 5:
                FuzzGetDeviceProfile(fdp);
                break;
            case 6:
                FuzzGetServiceProfile(fdp);
                break;
            case 7:
                FuzzGetCharacteristicProfile(fdp);
                break;
            case 8:
                FuzzDeleteServiceProfile(fdp);
                break;
            case 9:
                FuzzDeleteCharacteristicProfile(fdp);
                break;
            case 10:
                FuzzGetAllProfiles(fdp);
                break;
            case 11:
                FuzzFirstInitDB(fdp);
                break;
            case 12:
                FuzzOnDeviceOnline(fdp);
                break;
            case 13:
                FuzzOnUserChange(fdp);
                break;
            case 14:
                FuzzReInit(fdp);
                break;
            case 15:
                FuzzDeleteRemovedUserData(fdp);
                break;
            default:
                break;
        }
    }

    // Cleanup
    DeviceProfileManager::GetInstance().UnInit();
}
}
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    OHOS::DistributedDeviceProfile::DeviceProfileManagerFuzzer::FuzzDeviceProfileManager(data, size);
    return 0;
}

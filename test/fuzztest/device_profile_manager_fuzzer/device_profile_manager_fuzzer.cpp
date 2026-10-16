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

#include <cstddef>
#include <cstdint>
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
    constexpr int32_t MAX_PUT_PROFILE_BATCH_SIZE = 5;

    // Fuzz operation selectors consumed from the fuzz data.
    enum FuzzOperation : uint8_t {
        FUZZ_OP_PUT_DEVICE_PROFILE = 0,
        FUZZ_OP_PUT_SERVICE_PROFILE,
        FUZZ_OP_PUT_SERVICE_PROFILE_BATCH,
        FUZZ_OP_PUT_CHARACTERISTIC_PROFILE,
        FUZZ_OP_PUT_CHARACTERISTIC_PROFILE_BATCH,
        FUZZ_OP_GET_DEVICE_PROFILE,
        FUZZ_OP_GET_SERVICE_PROFILE,
        FUZZ_OP_GET_CHARACTERISTIC_PROFILE,
        FUZZ_OP_DELETE_SERVICE_PROFILE,
        FUZZ_OP_DELETE_CHARACTERISTIC_PROFILE,
        FUZZ_OP_GET_ALL_PROFILES,
        FUZZ_OP_FIRST_INIT_DB,
        FUZZ_OP_ON_DEVICE_ONLINE,
        FUZZ_OP_ON_USER_CHANGE,
        FUZZ_OP_RE_INIT,
        FUZZ_OP_DELETE_REMOVED_USER_DATA,
        FUZZ_OP_COUNT,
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
        int32_t count = fdp.ConsumeIntegralInRange<int32_t>(1, MAX_PUT_PROFILE_BATCH_SIZE);
        for (int32_t i = 0; i < count; i++) {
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
        int32_t count = fdp.ConsumeIntegralInRange<int32_t>(1, MAX_PUT_PROFILE_BATCH_SIZE);
        for (int32_t i = 0; i < count; i++) {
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
        int32_t userId = fdp.ConsumeIntegralInRange<int32_t>(INVALID_USER_ID, MAX_USER_ID);
        DeviceProfileManager::GetInstance().DeleteServiceProfile(deviceId, serviceName, isMultiUser, userId);
    }

    void FuzzDeleteCharacteristicProfile(FuzzedDataProvider& fdp)
    {
        std::string deviceId = ConsumeRandomString(fdp);
        std::string serviceName = ConsumeRandomString(fdp);
        std::string charKey = ConsumeRandomString(fdp);
        bool isMultiUser = fdp.ConsumeBool();
        int32_t userId = fdp.ConsumeIntegralInRange<int32_t>(INVALID_USER_ID, MAX_USER_ID);
        DeviceProfileManager::GetInstance().DeleteCharacteristicProfile(
            deviceId, serviceName, charKey, isMultiUser, userId);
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
        int32_t lastUserId = fdp.ConsumeIntegralInRange<int32_t>(INVALID_USER_ID, MAX_USER_ID);
        int32_t curUserId = fdp.ConsumeIntegralInRange<int32_t>(INVALID_USER_ID, MAX_USER_ID);
        DeviceProfileManager::GetInstance().OnUserChange(lastUserId, curUserId);
    }

    void FuzzReInit(FuzzedDataProvider& fdp)
    {
        DeviceProfileManager::GetInstance().ReInit();
    }

    void FuzzDeleteRemovedUserData(FuzzedDataProvider& fdp)
    {
        int32_t userId = fdp.ConsumeIntegralInRange<int32_t>(INVALID_USER_ID, MAX_USER_ID);
        DeviceProfileManager::GetInstance().DeleteRemovedUserData(userId);
    }

    using FuzzOperationHandler = void (*)(FuzzedDataProvider& fdp);

    constexpr FuzzOperationHandler FUZZ_OPERATION_HANDLERS[FUZZ_OP_COUNT] = {
        FuzzPutDeviceProfile,
        FuzzPutServiceProfile,
        FuzzPutServiceProfileBatch,
        FuzzPutCharacteristicProfile,
        FuzzPutCharacteristicProfileBatch,
        FuzzGetDeviceProfile,
        FuzzGetServiceProfile,
        FuzzGetCharacteristicProfile,
        FuzzDeleteServiceProfile,
        FuzzDeleteCharacteristicProfile,
        FuzzGetAllProfiles,
        FuzzFirstInitDB,
        FuzzOnDeviceOnline,
        FuzzOnUserChange,
        FuzzReInit,
        FuzzDeleteRemovedUserData,
    };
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
        uint8_t operation = fdp.ConsumeIntegral<uint8_t>() % FUZZ_OP_COUNT;
        FUZZ_OPERATION_HANDLERS[operation](fdp);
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

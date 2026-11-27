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

#include "device_profile_stub_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <fuzzer/FuzzedDataProvider.h>
#include <vector>

#include "dp_ipc_interface_code.h"
#include "i_distributed_device_profile.h"
#include "message_parcel.h"

using namespace OHOS::DistributedDeviceProfile;
using namespace OHOS;

namespace {
constexpr int32_t REWIND_READ_DATA = 0;
constexpr uint32_t MIN_IPC_CODE = static_cast<uint32_t>(DpIpcInterfaceCode::MIN);
constexpr uint32_t MAX_IPC_CODE = static_cast<uint32_t>(DpIpcInterfaceCode::MAX);
DeviceProfileStubFuzzer g_serviceTest;
} // namespace

namespace OHOS {
namespace DistributedDeviceProfile {

DeviceProfileStubFuzzer::DeviceProfileStubFuzzer()
{
    service_ = sptr<DistributedDeviceProfileServiceNew>::MakeSptr();
    if (service_) {
        service_->Init();
    }
}

DeviceProfileStubFuzzer::~DeviceProfileStubFuzzer()
{
    if (service_) {
        service_->UnInit();
    }
    service_ = nullptr;
}

void DeviceProfileStubFuzzer::TestServiceStub(const uint32_t code, const uint8_t* data, size_t size)
{
    if (service_ == nullptr) {
        return;
    }

    MessageParcel datas;
    if (!datas.WriteInterfaceToken(IDistributedDeviceProfile::GetDescriptor())) {
        return;
    }
    if (size > 0 && !datas.WriteBuffer(data, size)) {
        return;
    }
    datas.RewindRead(REWIND_READ_DATA);
    MessageParcel reply;
    MessageOption option;
    service_->OnRemoteRequest(code, datas, reply, option);
}

} // namespace DistributedDeviceProfile
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0) {
        return 0;
    }

    FuzzedDataProvider fdp(data, size);
    const uint32_t code = fdp.ConsumeIntegralInRange<uint32_t>(MIN_IPC_CODE, MAX_IPC_CODE);
    const std::vector<uint8_t> payload = fdp.ConsumeRemainingBytes<uint8_t>();
    g_serviceTest.TestServiceStub(code, payload.data(), payload.size());
    return 0;
}

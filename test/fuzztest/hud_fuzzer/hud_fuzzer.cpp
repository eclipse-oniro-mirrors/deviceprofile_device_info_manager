/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include "hud_fuzzer.h"

#include <cstddef>
#include <cstdint>

#include "message_parcel.h"
#include "securec.h"
#include "distributed_device_profile_service_new.h"
#include "i_distributed_device_profile.h" // Added for GetDescriptor()

using namespace OHOS::DistributedDeviceProfile;
using namespace OHOS;

namespace {
const int32_t REWIND_READ_DATA = 0;
HudFuzzerTest g_serviceTest;
} // namespace

namespace OHOS {
namespace DistributedDeviceProfile {

HudFuzzerTest::HudFuzzerTest()
{
    service_ = new (std::nothrow) DistributedDeviceProfileServiceNew();
    if (service_) {
        service_->Init();
    }
}

HudFuzzerTest::~HudFuzzerTest()
{
    if (service_) {
        service_->UnInit();
    }
    service_ = nullptr;
}

void HudFuzzerTest::TestServiceStub(const uint32_t code, const uint8_t* data, size_t size)
{
    if (service_ == nullptr) {
        return;
    }

    MessageParcel datas;
    std::u16string descriptor = IDistributedDeviceProfile::GetDescriptor();
    datas.WriteInterfaceToken(descriptor);
    datas.WriteBuffer(data, size);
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
    if (data == nullptr || size < sizeof(uint32_t)) {
        return 0;
    }

    // We use the first 4 bytes as the IPC code to fuzz different endpoints
    uint32_t code = 0;
    if (memcpy_s(&code, sizeof(code), data, sizeof(code)) != EOK) {
        return 0;
    }
    const uint8_t* payload = data + sizeof(uint32_t);
    size_t payloadSize = size - sizeof(uint32_t);

    g_serviceTest.TestServiceStub(code, payload, payloadSize);
    return 0;
}

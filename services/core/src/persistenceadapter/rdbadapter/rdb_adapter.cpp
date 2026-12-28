/*
 * Copyright (c) 2023-2025 Huawei Device Co., Ltd.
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

#include <mutex>
#include <chrono>
#include <unistd.h>
#include <map>
#include <set>
#include <tuple>
#include <vector>
#include "rdb_adapter.h"
#include "rdb_errno.h"
#include "cJSON.h"
#include "distributed_device_profile_constants.h"
#include "distributed_device_profile_errors.h"
#include "distributed_device_profile_log.h"
#include "profile_utils.h"

namespace OHOS {
namespace DistributedDeviceProfile {
using namespace std::chrono_literals;
namespace {
    constexpr const char* TABLES[] = {
        "trust_device_table",
        "accesser_table",
        "accessee_table",
        "access_control_table",
        "subscribe_trust_info_table"
    };

    bool IsKnownTable(const std::string& table)
    {
        for (const char* name : TABLES) {
            if (table.compare(name) == 0) {
                return true;
            }
        }
        return false;
    }
    constexpr char TAG[] = "rdbAdapter";
    constexpr char ACL_COLUMN_TYPE_TEXT[] = "TEXT";
    constexpr char ACL_COLUMN_TYPE_INTEGER[] = "INTEGER";
    constexpr char ACL_LEGACY_SESSION_KEY_COLUMN[] = "sessionKey";
    // Key written by device_manager into accesser/accessee extraData; value is the device type.
    constexpr char ACL_DEVICE_TYPE_KEY[] = "deviceType";
    // DmDeviceType::DEVICE_TYPE_CAR = 0x83 in device_manager.
    constexpr int32_t ACL_DEVICE_TYPE_CAR = 131;
    // BindType::SAME_ACCOUNT in DP; DM_IDENTICAL_ACCOUNT in device_manager has the same value.
    constexpr int32_t ACL_BIND_TYPE_SAME_ACCOUNT = 1;
}

RdbAdapter::RdbAdapter()
{
    HILOGI("rdbAdapter constructor");
}

RdbAdapter::~RdbAdapter()
{
    HILOGI("rdbAdapter destructor");
}

int32_t RdbAdapter::Init()
{
    HILOGI("begin");
    std::lock_guard<std::mutex> initLock(InitMtx_);
    int32_t ret = CheckMigrateDB();
    if (ret != DP_NOT_NEED_MIGRATION) {
        return ret;
    }
    HILOGI("not need MigrateDatabase");
    {
        std::lock_guard<std::mutex> lock(rdbAdapterMtx_);
        ret = ConnectDB(store_, RDB_VERSION_8_0, ACL_RDB_PATH + DATABASE_NAME);
    }
    if (ret != DP_SUCCESS) {
        HILOGE("Connect new DB failed,ret:%{public}d", ret);
        return ret;
    }
    HILOGI("Connect new DB succeed");
    return DP_SUCCESS;
}

int32_t RdbAdapter::UnInit()
{
    HILOGI("rdbAdapter unInit");
    {
        std::lock_guard<std::mutex> lock(rdbAdapterMtx_);
        store_ = nullptr;
    }
    return DP_SUCCESS;
}

int32_t RdbAdapter::Put(int64_t& outRowId, const std::string& table, const ValuesBucket& values)
{
    if (!IsKnownTable(table)) {
        HILOGE("table does not exist");
        return DP_RDBADAPTER_TABLE_NOT_EXIST;
    }
    {
        std::lock_guard<std::mutex> lock(rdbAdapterMtx_);
        if (store_ == nullptr) {
            HILOGE("RDBStore_ is null");
            return DP_RDB_DB_PTR_NULL;
        }
        int32_t ret = store_->Insert(outRowId, table, values);
        if (ret == E_SQLITE_CORRUPT) {
            HILOGE("database corrupt ret:%{public}d", ret);
            int32_t restoreRet = store_->Restore("");
            if (restoreRet != E_OK) {
                HILOGE("Restore failed restoreRet:%{public}d", restoreRet);
                return DP_RDB_DATABASE_RESTORE_FAIL;
            }
            ret = store_->Insert(outRowId, table, values);
        }
        if (ret != E_OK) {
            HILOGE("rdbAdapter put failed ret:%{public}d", ret);
            return DP_RDBADAPTER_PUT_FAIL;
        }
    }
    return DP_SUCCESS;
}

int32_t RdbAdapter::Delete(int32_t& deleteRows, const std::string& table, const std::string& whereClause,
    const std::vector<ValueObject>& bindArgs)
{
    if (!IsKnownTable(table)) {
        HILOGE("table does not exist");
        return DP_RDBADAPTER_TABLE_NOT_EXIST;
    }
    {
        std::lock_guard<std::mutex> lock(rdbAdapterMtx_);
        if (store_ == nullptr) {
            HILOGE("RDBStore_ is null");
            return DP_RDB_DB_PTR_NULL;
        }
        int32_t ret = store_->Delete(deleteRows, table, whereClause, bindArgs);
        if (ret == E_SQLITE_CORRUPT) {
            HILOGE("database corrupt ret:%{public}d", ret);
            int32_t restoreRet = store_->Restore("");
            if (restoreRet != E_OK) {
                HILOGE("Restore failed restoreRet:%{public}d", restoreRet);
                return DP_RDB_DATABASE_RESTORE_FAIL;
            }
            ret = store_->Delete(deleteRows, table, whereClause, bindArgs);
        }
        if (ret != E_OK) {
            HILOGE("rdbAdapter delete failed ret:%{public}d", ret);
            return DP_RDBADAPTER_DELETE_FAIL;
        }
    }
    return DP_SUCCESS;
}

int32_t RdbAdapter::Update(int32_t& changedRows, const std::string& table, const ValuesBucket& values,
    const std::string& whereClause, const std::vector<ValueObject>& bindArgs)
{
    if (!IsKnownTable(table)) {
        HILOGE("table does not exist");
        return DP_RDBADAPTER_TABLE_NOT_EXIST;
    }
    {
        std::lock_guard<std::mutex> lock(rdbAdapterMtx_);
        if (store_ == nullptr) {
            HILOGE("RDBStore_ is null");
            return DP_RDB_DB_PTR_NULL;
        }
        int32_t ret = store_->Update(changedRows, table, values, whereClause, bindArgs);
        if (ret == E_SQLITE_CORRUPT) {
            HILOGE("database corrupt ret:%{public}d", ret);
            int32_t restoreRet = store_->Restore("");
            if (restoreRet != E_OK) {
                HILOGE("Restore failed restoreRet:%{public}d", restoreRet);
                return DP_RDB_DATABASE_RESTORE_FAIL;
            }
            ret = store_->Update(changedRows, table, values, whereClause, bindArgs);
        }
        if (ret != E_OK) {
            HILOGE("rdbAdapter update failed ret:%{public}d", ret);
            return DP_RDBADAPTER_UPDATE_FAIL;
        }
    }
    return DP_SUCCESS;
}

std::shared_ptr<ResultSet> RdbAdapter::Get(const std::string& sql, const std::vector<ValueObject>& args)
{
    std::shared_ptr<ResultSet> resultSet = nullptr;
    {
        std::lock_guard<std::mutex> lock(rdbAdapterMtx_);
        if (store_ == nullptr) {
            HILOGE("RDBStore_ is null");
            return nullptr;
        }
        resultSet = store_->QueryByStep(sql, args);
        if (resultSet == nullptr) {
            HILOGE("resultSet is null");
            return nullptr;
        }
        int32_t rowCount = ROWCOUNT_INIT;
        int32_t ret = resultSet->GetRowCount(rowCount);
        if (ret == E_SQLITE_CORRUPT) {
            HILOGE("database corrupt ret:%{public}d", ret);
            resultSet->Close();
            ret = store_->Restore("");
            if (ret != E_OK) {
                HILOGE("Restore failed ret:%{public}d", ret);
                return nullptr;
            }
            resultSet = store_->QueryByStep(sql, args);
        }
    }
    return resultSet;
}

int32_t RdbAdapter::GetRDBPtr(std::shared_ptr<RdbStore>& store, int32_t DBVersion, const std::string& path)
{
    int32_t version = DBVersion;
    OpenCallback helper;
    RdbStoreConfig config(path);
    config.SetHaMode(HAMode::MAIN_REPLICA);
    config.SetAllowRebuild(true);
    int32_t errCode = E_OK;
    store = RdbHelper::GetRdbStore(config, version, helper, errCode);
    if (store == nullptr) {
        HILOGE("RDBStore_ is null");
        return DP_RDB_DB_PTR_NULL;
    }
    NativeRdb::RebuiltType rebuiltType = NativeRdb::RebuiltType::NONE;
    errCode = store->GetRebuilt(rebuiltType);
    if (errCode != E_OK) {
        HILOGE("GetRDBPtr failed errCode:%{public}d", errCode);
        return DP_GET_RDBSTORE_FAIL;
    }
    if (rebuiltType == NativeRdb::RebuiltType::REBUILT) {
        HILOGE("database corrupt");
        int32_t restoreRet = store->Restore("");
        if (restoreRet != E_OK) {
            HILOGE("Restore failed restoreRet:%{public}d", restoreRet);
            return DP_RDB_DATABASE_RESTORE_FAIL;
        }
    }
    return DP_SUCCESS;
}

int32_t RdbAdapter::CreateTable(const std::string& sql)
{
    {
        std::lock_guard<std::mutex> lock(rdbAdapterMtx_);
        if (store_ == nullptr) {
            HILOGE("RDBStore_ is null");
            return DP_RDB_DB_PTR_NULL;
        }
        if (store_->ExecuteSql(sql) != E_OK) {
            HILOGE("rdbAdapter create table failed");
            return DP_RDBADAPTER_CREATE_TABLE_FAIL;
        }
    }
    return DP_SUCCESS;
}

int32_t RdbAdapter::MigrateDatabase()
{
    int32_t ret = ConnectDB(preMigStore_, RDB_VERSION_8_0, RDB_PATH + DATABASE_NAME);
    if (ret != DP_SUCCESS) {
        HILOGE("Connect preMigStore DB failed,ret:%{public}d", ret);
        return ret;
    }

    if (preMigStore_ == nullptr) {
        HILOGE("preMigStore is nullptr");
        return DP_RDB_DB_PTR_NULL;
    }
    ret = preMigStore_->Backup(ACL_RDB_PATH + DATABASE_NAME);
    if (ret != DP_SUCCESS) {
        HILOGE("Backup failed,ret:%{public}d", ret);
        return DP_PRE_MIGRATION_DB_AVAILABLE;
    }

    ret = ConnectDB(postMigStore_, RDB_VERSION_8_0, ACL_RDB_PATH + DATABASE_NAME);
    if (ret != DP_SUCCESS) {
        HILOGE("ConnectNewDB failed,use old DB,ret:%{public}d", ret);
        return DP_PRE_MIGRATION_DB_AVAILABLE;
    }

    ret = RdbHelper::DeleteRdbStore(RDB_PATH + DATABASE_NAME);
    if (ret != DP_SUCCESS) {
        HILOGE("DeleteRdbStore failed,ret:%{public}d", ret);
        if (access((RDB_PATH + DATABASE_NAME).c_str(), F_OK) != DP_SUCCESS) {
            HILOGE("old DB not exit");
            return DP_PRE_MIGRATION_DB_UNAVAILABLE;
        }
        preMigStore_ = nullptr;
        ret = ConnectDB(preMigStore_, RDB_VERSION_8_0, RDB_PATH + DATABASE_NAME);
        if (ret != DP_SUCCESS) {
            HILOGE("Connect preMigStore DB failed,ret:%{public}d", ret);
            return ret;
        }
        return DP_PRE_MIGRATION_DB_AVAILABLE;
    }
    return DP_SUCCESS;
}

int32_t RdbAdapter::CheckMigrateDB()
{
    if (access((RDB_PATH + DATABASE_NAME).c_str(), F_OK) != DP_SUCCESS) {
        return DP_NOT_NEED_MIGRATION;
    }
    HILOGI("MigrateDatabase begin");
    int32_t migrateRet = MigrateDatabase();
    if (migrateRet == DP_PRE_MIGRATION_DB_AVAILABLE) {
        HILOGE("MigrateDatabase failed,use oldDB");
        if (preMigStore_ == nullptr) {
            HILOGE("preMigStore is nullptr");
            return DP_RDB_DB_PTR_NULL;
        }
        {
            std::lock_guard<std::mutex> lock(rdbAdapterMtx_);
            store_ = preMigStore_;
        }
        postMigStore_ = nullptr;
        return DP_SUCCESS;
    }
    if (migrateRet != DP_SUCCESS) {
        HILOGE("MigrateDatabase failed,ret:%{public}d", migrateRet);
        return migrateRet;
    }
    if (postMigStore_ == nullptr) {
        HILOGE("postMigStore is nullptr");
        return DP_RDB_DB_PTR_NULL;
    }
    {
        std::lock_guard<std::mutex> lock(rdbAdapterMtx_);
        store_ = postMigStore_;
    }
    preMigStore_ = nullptr;
    HILOGI("MigrateDatabase succeed!");
    return DP_SUCCESS;
}
    
int32_t RdbAdapter::ConnectDB(std::shared_ptr<RdbStore>& store, int32_t DBVersion, const std::string& path)
{
    int32_t retryTimes = RDB_INIT_MAX_TIMES;
    while (retryTimes > 0) {
        if (GetRDBPtr(store, DBVersion, path) == DP_SUCCESS) {
            HILOGI("succeed");
            return DP_SUCCESS;
        }
        usleep(RDB_INIT_INTERVAL_TIME);
        retryTimes--;
    }
    HILOGE("failed");
    return DP_RDBADAPTER_INIT_FAIL;
}

int32_t OpenCallback::OnCreate(RdbStore& store)
{
    HILOGI("rdbStore create");
    if (CreateTable(store) != DP_SUCCESS) {
        HILOGE("CreateTable failed");
        return DP_CREATE_TABLE_FAIL;
    }
    if (CreateUniqueIndex(store) != DP_SUCCESS) {
        HILOGE("CreateUniqueIndex failed");
        return DP_CREATE_UNIQUE_INDEX_FAIL;
    }
    return DP_SUCCESS;
}

int32_t OpenCallback::OnUpgrade(RdbStore& store, int oldVersion, int newVersion)
{
    HILOGI("rdbStore upgrade, oldVersion : %{public}d, newVersion : %{public}d", oldVersion, newVersion);
    if (oldVersion >= newVersion) {
        HILOGE("oldVersion is not less than newVersion, skip upgrade");
        return DP_NOT_SUPPORT;
    }
    for (int32_t version = oldVersion; version < newVersion; ++version) {
        int32_t ret = UpgradeOneStep(store, version, version + 1);
        if (ret != DP_SUCCESS) {
            HILOGE("upgrade step from %{public}d to %{public}d failed, ret : %{public}d",
                version, version + 1, ret);
            return ret;
        }
    }
    return DP_SUCCESS;
}

int32_t OpenCallback::UpgradeOneStep(RdbStore& store, int fromVersion, int toVersion)
{
    if (fromVersion == RDB_VERSION && toVersion == RDB_VERSION_5_1) {
        return UpgradeVersionOneToTwo(store);
    }
    if (fromVersion == RDB_VERSION_5_1 && toVersion == RDB_VERSION_5_1_2) {
        return UpgradeVersionTwoToThree(store);
    }
    if (fromVersion == RDB_VERSION_5_1_2 && toVersion == RDB_VERSION_8_0) {
        return UpgradeVersionThreeToFour(store);
    }
    HILOGE("unsupported upgrade step from %{public}d to %{public}d", fromVersion, toVersion);
    return DP_NOT_SUPPORT;
}

int32_t OpenCallback::CreateTable(RdbStore& store)
{
    std::lock_guard<std::mutex> lock(rdbStoreMtx_);
    if (store.ExecuteSql(CREATE_TURST_DEVICE_TABLE_SQL) != NativeRdb::E_OK) {
        HILOGE("trustdevice_table create failed");
        return DP_CREATE_TABLE_FAIL;
    }
    if (store.ExecuteSql(CREATE_ACCESS_CONTROL_TABLE_SQL) != NativeRdb::E_OK) {
        HILOGE("accesscontrol_table create failed");
        return DP_CREATE_TABLE_FAIL;
    }
    if (store.ExecuteSql(CREATE_ACCESSER_TABLE_SQL) != NativeRdb::E_OK) {
        HILOGE("accessertable create failed");
        return DP_CREATE_TABLE_FAIL;
    }
    if (store.ExecuteSql(CREATE_ACCESSEE_TABLE_SQL) != NativeRdb::E_OK) {
        HILOGE("accesseetable create failed");
        return DP_CREATE_TABLE_FAIL;
    }
    return DP_SUCCESS;
}

int32_t OpenCallback::CreateUniqueIndex(RdbStore& store)
{
    std::lock_guard<std::mutex> lock(rdbStoreMtx_);
    if (store.ExecuteSql(CREATE_TURST_DEVICE_TABLE_UNIQUE_INDEX_SQL) != NativeRdb::E_OK) {
        HILOGE("trustdevice_table unique index create failed");
        return DP_CREATE_UNIQUE_INDEX_FAIL;
    }
    if (store.ExecuteSql(CREATE_ACCESS_CONTROL_TABLE_UNIQUE_INDEX_SQL) != NativeRdb::E_OK) {
        HILOGE("accesscontrol_table unique index create failed");
        return DP_CREATE_UNIQUE_INDEX_FAIL;
    }
    if (store.ExecuteSql(CREATE_ACCESSER_TABLE_UNIQUE_INDEX_SQL) != NativeRdb::E_OK) {
        HILOGE("accessertable unique index create failed");
        return DP_CREATE_UNIQUE_INDEX_FAIL;
    }
    if (store.ExecuteSql(CREATE_ACCESSEE_TABLE_UNIQUE_INDEX_SQL) != NativeRdb::E_OK) {
        HILOGE("accesseetable unique index create failed");
        return DP_CREATE_UNIQUE_INDEX_FAIL;
    }
    return DP_SUCCESS;
}

int32_t OpenCallback::UpgradeVersionOneToTwo(RdbStore& store)
{
    int32_t ret = AddAcerColumnOneToTwo(store);
    if (ret != DP_SUCCESS) {
        HILOGE("AddAcerColumn failed");
        return ret;
    }
    ret = AddAceeColumnOneToTwo(store);
    if (ret != DP_SUCCESS) {
        HILOGE("AddAceeColumn failed");
        return ret;
    }
    ret = DropAndRebuildIndex(store);
    if (ret != DP_SUCCESS) {
        HILOGE("DropAndRebuildIndex failed");
        return ret;
    }
    return DP_SUCCESS;
}

int32_t OpenCallback::UpgradeVersionTwoToThree(RdbStore &store)
{
    int32_t ret = AddAclColumnTwoToThree(store);
    if (ret != DP_SUCCESS) {
        HILOGE("AddAclColumnTwoToThree failed");
        return ret;
    }
    ret = AddAcerColumnTwoToThree(store);
    if (ret != DP_SUCCESS) {
        HILOGE("AddAcerColumnTwoToThree failed");
        return ret;
    }
    ret = AddAceeColumnTwoToThree(store);
    if (ret != DP_SUCCESS) {
        HILOGE("AddAceeColumnTwoToThree failed");
        return ret;
    }
    ret = DropAndRebuildIndex(store);
    if (ret != DP_SUCCESS) {
        HILOGE("DropAndRebuildIndex failed");
        return ret;
    }
    return DP_SUCCESS;
}

int32_t OpenCallback::AddAcerColumnOneToTwo(RdbStore& store)
{
    std::lock_guard<std::mutex> lock(rdbStoreMtx_);
    if (store.ExecuteSql(ALTER_TABLE_ACER_ADD_COLUMN_ACER_DEVICE_NAME) != NativeRdb::E_OK) {
        HILOGE("add column accesserDeviceName to acer table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    if (store.ExecuteSql(ALTER_TABLE_ACER_ADD_COLUMN_ACER_SERVICE_NAME) != NativeRdb::E_OK) {
        HILOGE("add column accesserServiceName to acer table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    if (store.ExecuteSql(ALTER_TABLE_ACER_ADD_COLUMN_ACER_CREDENTIAL_ID) != NativeRdb::E_OK) {
        HILOGE("add column accesserCredentialId to acer table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    if (store.ExecuteSql(ALTER_TABLE_ACER_ADD_COLUMN_ACER_STATUS) != NativeRdb::E_OK) {
        HILOGE("add column accesserStatus to acer table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    if (store.ExecuteSql(ALTER_TABLE_ACER_ADD_COLUMN_ACER_SESSION_KEY_ID) != NativeRdb::E_OK) {
        HILOGE("add column accesserSessionKeyId to acer table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    if (store.ExecuteSql(ALTER_TABLE_ACER_ADD_COLUMN_ACER_SESSION_KEY_TIMESTAMP) != NativeRdb::E_OK) {
        HILOGE("add column accesserSessionKeyTimeStamp to acer table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    return DP_SUCCESS;
}

int32_t OpenCallback::AddAceeColumnOneToTwo(RdbStore &store)
{
    std::lock_guard<std::mutex> lock(rdbStoreMtx_);
    if (store.ExecuteSql(ALTER_TABLE_ACEE_ADD_COLUMN_ACEE_DEVICE_NAME) != NativeRdb::E_OK) {
        HILOGE("add column accesseeDeviceName to acee table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    if (store.ExecuteSql(ALTER_TABLE_ACEE_ADD_COLUMN_ACEE_SERVICE_NAME) != NativeRdb::E_OK) {
        HILOGE("add column accesseeServiceName to acee table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    if (store.ExecuteSql(ALTER_TABLE_ACEE_ADD_COLUMN_ACEE_CREDENTIAL_ID) != NativeRdb::E_OK) {
        HILOGE("add column accesseeCredentialId to acee table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    if (store.ExecuteSql(ALTER_TABLE_ACEE_ADD_COLUMN_ACEE_STATUS) != NativeRdb::E_OK) {
        HILOGE("add column accesseeStatus to acee table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    if (store.ExecuteSql(ALTER_TABLE_ACEE_ADD_COLUMN_ACEE_SESSION_KEY_ID) != NativeRdb::E_OK) {
        HILOGE("add column accesseeSessionKeyId to acee table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    if (store.ExecuteSql(ALTER_TABLE_ACEE_ADD_COLUMN_ACEE_SESSION_KEY_TIMESTAMP) != NativeRdb::E_OK) {
        HILOGE("add column accesseeSessionKeyTimeStamp to acee table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    return DP_SUCCESS;
}

int32_t OpenCallback::AddAclColumnTwoToThree(RdbStore &store)
{
    std::lock_guard<std::mutex> lock(rdbStoreMtx_);
    if (store.ExecuteSql(ALTER_TABLE_ACCESS_CONTROL_ADD_COLUMN_EXTRA_DATA) != NativeRdb::E_OK) {
        HILOGE("add column extraData to acL table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    return DP_SUCCESS;
}

int32_t OpenCallback::AddAcerColumnTwoToThree(RdbStore &store)
{
    std::lock_guard<std::mutex> lock(rdbStoreMtx_);
    if (store.ExecuteSql(ALTER_TABLE_ACER_ADD_COLUMN_ACER_CREDENTIAL_ID_STR) != NativeRdb::E_OK) {
        HILOGE("add column accesserCredentialIdStr to acer table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    if (store.ExecuteSql(ALTER_TABLE_ACER_ADD_COLUMN_ACER_EXTRA_DATA) != NativeRdb::E_OK) {
        HILOGE("add column accesserExtraData to acer table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    return DP_SUCCESS;
}

int32_t OpenCallback::AddAceeColumnTwoToThree(RdbStore &store)
{
    std::lock_guard<std::mutex> lock(rdbStoreMtx_);
    if (store.ExecuteSql(ALTER_TABLE_ACEE_ADD_COLUMN_ACEE_CREDENTIAL_ID_STR) != NativeRdb::E_OK) {
        HILOGE("add column accesseeCredentialIdStr to acee table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    if (store.ExecuteSql(ALTER_TABLE_ACEE_ADD_COLUMN_ACEE_EXTRA_DATA) != NativeRdb::E_OK) {
        HILOGE("add column accesseeExtraData to acee table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    return DP_SUCCESS;
}

int32_t OpenCallback::UpgradeVersionThreeToFour(RdbStore &store)
{
    int32_t ret = AddAclColumnThreeToFour(store);
    if (ret != DP_SUCCESS) {
        HILOGE("AddAclColumnThreeToFour failed");
        return ret;
    }
    // The car (cockpit) service binding has no commercial legacy data, so the ACL rows left by
    // the test phase are wiped on upgrade. Doing it before the index rebuild and the backfill
    // keeps both steps working on the remaining rows only.
    ret = DeleteCarDeviceAcl(store);
    if (ret != DP_SUCCESS) {
        HILOGE("DeleteCarDeviceAcl failed");
        return ret;
    }
    ret = DeleteOrphanAccesserAccessee(store);
    if (ret != DP_SUCCESS) {
        HILOGE("DeleteOrphanAccesserAccessee failed");
        return ret;
    }
    // The session key reference moves from the accesser/accessee row to the ACL row, and the
    // accesser/accessee rows that only differed by session key are merged into one subject row.
    ret = LiftSessionKeyToAcl(store);
    if (ret != DP_SUCCESS) {
        HILOGE("LiftSessionKeyToAcl failed");
        return ret;
    }
    ret = DeleteOrphanAccesserAccessee(store);
    if (ret != DP_SUCCESS) {
        HILOGE("DeleteOrphanAccesserAccessee after lift failed");
        return ret;
    }
    ret = RebuildIndexThreeToFour(store);
    if (ret != DP_SUCCESS) {
        HILOGE("RebuildIndexThreeToFour failed");
        return ret;
    }
    ret = BackfillServiceIdColumn(store);
    if (ret != DP_SUCCESS) {
        HILOGE("BackfillServiceIdColumn failed");
        return ret;
    }
    ret = DeleteOrphanAcl(store);
    if (ret != DP_SUCCESS) {
        HILOGE("DeleteOrphanAcl failed");
        return ret;
    }
    return DP_SUCCESS;
}

int32_t OpenCallback::RebuildIndexThreeToFour(RdbStore &store)
{
    std::lock_guard<std::mutex> lock(rdbStoreMtx_);
    // The legacy unique index still covers the reserved sessionKey column, so it must go first.
    if (store.ExecuteSql(DROP_OLD_UNIQUE_INDEX_ON_ACCESS_CONTROL) != NativeRdb::E_OK) {
        HILOGE("delete old unique index to acl table failed");
        return DP_CREATE_UNIQUE_INDEX_FAIL;
    }
    // sessionKey was never written; drop it. The check keeps the step safe to retry.
    int32_t errCode = DP_SUCCESS;
    bool sessionKeyExists = ProfileUtils::IsExistColumn(store, ACCESS_CONTROL_TABLE, ACL_LEGACY_SESSION_KEY_COLUMN,
        ACL_COLUMN_TYPE_TEXT, errCode);
    if (errCode != DP_SUCCESS) {
        HILOGE("check legacy sessionKey column failed, errCode : %{public}d", errCode);
        return errCode;
    }
    if (sessionKeyExists) {
        if (store.ExecuteSql(ALTER_TABLE_ACCESS_CONTROL_DROP_COLUMN_SESSION_KEY) != NativeRdb::E_OK) {
            HILOGE("drop legacy sessionKey column failed");
            return DP_CREATE_TABLE_FAIL;
        }
    }
    if (store.ExecuteSql(CREATE_ACCESS_CONTROL_TABLE_UNIQUE_INDEX_SQL) != NativeRdb::E_OK) {
        HILOGE("create new unique index to acl table failed");
        return DP_CREATE_UNIQUE_INDEX_FAIL;
    }
    // The accesser/accessee indexes are rebuilt without the session key id: one subject row.
    if (store.ExecuteSql(DROP_OLD_UNIQUE_INDEX_ON_ACER_IF_EXISTS) != NativeRdb::E_OK) {
        HILOGE("delete old unique index to acer table failed");
        return DP_CREATE_UNIQUE_INDEX_FAIL;
    }
    if (store.ExecuteSql(DROP_OLD_UNIQUE_INDEX_ON_ACEE_IF_EXISTS) != NativeRdb::E_OK) {
        HILOGE("delete old unique index to acee table failed");
        return DP_CREATE_UNIQUE_INDEX_FAIL;
    }
    if (store.ExecuteSql(CREATE_ACCESSER_TABLE_UNIQUE_INDEX_SQL) != NativeRdb::E_OK) {
        HILOGE("create new unique index to acer table failed");
        return DP_CREATE_UNIQUE_INDEX_FAIL;
    }
    if (store.ExecuteSql(CREATE_ACCESSEE_TABLE_UNIQUE_INDEX_SQL) != NativeRdb::E_OK) {
        HILOGE("create new unique index to acee table failed");
        return DP_CREATE_UNIQUE_INDEX_FAIL;
    }
    return DP_SUCCESS;
}

namespace {
struct SubjectRowKey {
    std::string deviceId;
    int32_t userId = 0;
    std::string accountId;
    int64_t tokenId = 0;
    std::string bundleName;
    std::string hapSignature;
    uint32_t bindLevel = 0;
    std::string deviceName;
    std::string serviceName;
    std::string credentialIdStr;
    int32_t status = 0;
    bool operator<(const SubjectRowKey &other) const
    {
        auto tuple = [](const SubjectRowKey &k) {
            return std::tie(k.deviceId, k.userId, k.accountId, k.tokenId, k.bundleName, k.hapSignature, k.bindLevel,
                k.deviceName, k.serviceName, k.credentialIdStr, k.status);
        };
        return tuple(*this) < tuple(other);
    }
};

struct SubjectSessionKey {
    int32_t sessionKeyId = -1;
    int64_t skTimeStamp = 0;
};

int32_t CollectSubjectRows(RdbStore &store, const std::string &table, const std::string &idColumn,
    const std::string &deviceColumn, const std::string &userColumn, const std::string &accountColumn,
    const std::string &tokenColumn, const std::string &bundleColumn, const std::string &signatureColumn,
    const std::string &bindLevelColumn, const std::string &deviceNameColumn, const std::string &serviceNameColumn,
    const std::string &credentialStrColumn, const std::string &statusColumn, const std::string &sessionKeyColumn,
    const std::string &timeStampColumn, std::map<int64_t, SubjectSessionKey> &sessionKeyById,
    std::map<SubjectRowKey, std::vector<int64_t>> &rowsBySubject)
{
    std::string sql = "SELECT * FROM " + table;
    std::shared_ptr<ResultSet> resultSet = store.QuerySql(sql, std::vector<ValueObject> {});
    if (resultSet == nullptr) {
        HILOGE("resultSet is nullptr");
        return DP_GET_RESULTSET_FAIL;
    }
    while (resultSet->GoToNextRow() == DP_SUCCESS) {
        RowEntity rowEntity;
        if (resultSet->GetRow(rowEntity) != DP_SUCCESS) {
            HILOGE("GetRow failed");
            resultSet->Close();
            return DP_GET_RESULTSET_FAIL;
        }
        int64_t rowId = rowEntity.Get(idColumn);
        SubjectSessionKey sessionKey;
        int32_t sessionKeyId = rowEntity.Get(sessionKeyColumn);
        int64_t skTimeStamp = rowEntity.Get(timeStampColumn);
        sessionKey.sessionKeyId = sessionKeyId;
        sessionKey.skTimeStamp = skTimeStamp;
        sessionKeyById[rowId] = sessionKey;
        SubjectRowKey key;
        // RowEntity::Get yields a ValueObject; assign through a named value so the conversion
        // to the column type is unambiguous.
        std::string deviceId = rowEntity.Get(deviceColumn);
        int32_t userId = rowEntity.Get(userColumn);
        std::string accountId = rowEntity.Get(accountColumn);
        int64_t tokenId = rowEntity.Get(tokenColumn);
        std::string bundleName = rowEntity.Get(bundleColumn);
        std::string hapSignature = rowEntity.Get(signatureColumn);
        int32_t bindLevel = rowEntity.Get(bindLevelColumn);
        std::string deviceName = rowEntity.Get(deviceNameColumn);
        std::string serviceName = rowEntity.Get(serviceNameColumn);
        std::string credentialIdStr = rowEntity.Get(credentialStrColumn);
        int32_t status = rowEntity.Get(statusColumn);
        key.deviceId = deviceId;
        key.userId = userId;
        key.accountId = accountId;
        key.tokenId = tokenId;
        key.bundleName = bundleName;
        key.hapSignature = hapSignature;
        key.bindLevel = static_cast<uint32_t>(bindLevel);
        key.deviceName = deviceName;
        key.serviceName = serviceName;
        key.credentialIdStr = credentialIdStr;
        key.status = status;
        rowsBySubject[key].push_back(rowId);
    }
    resultSet->Close();
    return DP_SUCCESS;
}

// Every row of a subject is re-pointed to the canonical (smallest) row id of that subject.
void BuildCanonicalMap(const std::map<SubjectRowKey, std::vector<int64_t>> &rowsBySubject,
    std::map<int64_t, int64_t> &canonicalById)
{
    for (const auto &entry : rowsBySubject) {
        int64_t canonical = entry.second.front();
        for (int64_t id : entry.second) {
            if (id < canonical) {
                canonical = id;
            }
        }
        for (int64_t id : entry.second) {
            canonicalById[id] = canonical;
        }
    }
}
} // namespace

int32_t OpenCallback::LiftSessionKeyToAcl(RdbStore &store)
{
    std::lock_guard<std::mutex> lock(rdbStoreMtx_);
    std::map<int64_t, SubjectSessionKey> accesserKeyById;
    std::map<SubjectRowKey, std::vector<int64_t>> accesserRows;
    int32_t ret = CollectSubjectRows(store, ACCESSER_TABLE, ACCESSER_ID, ACCESSER_DEVICE_ID, ACCESSER_USER_ID,
        ACCESSER_ACCOUNT_ID, ACCESSER_TOKEN_ID, ACCESSER_BUNDLE_NAME, ACCESSER_HAP_SIGNATURE, ACCESSER_BIND_LEVEL,
        ACCESSER_DEVICE_NAME, ACCESSER_SERVICE_NAME, ACCESSER_CREDENTIAL_ID_STR, ACCESSER_STATUS,
        ACCESSER_SESSION_KEY_ID, ACCESSER_SESSION_KEY_TIMESTAMP, accesserKeyById, accesserRows);
    if (ret != DP_SUCCESS) {
        HILOGE("collect accesser rows failed");
        return ret;
    }
    std::map<int64_t, SubjectSessionKey> accesseeKeyById;
    std::map<SubjectRowKey, std::vector<int64_t>> accesseeRows;
    ret = CollectSubjectRows(store, ACCESSEE_TABLE, ACCESSEE_ID, ACCESSEE_DEVICE_ID, ACCESSEE_USER_ID,
        ACCESSEE_ACCOUNT_ID, ACCESSEE_TOKEN_ID, ACCESSEE_BUNDLE_NAME, ACCESSEE_HAP_SIGNATURE, ACCESSEE_BIND_LEVEL,
        ACCESSEE_DEVICE_NAME, ACCESSEE_SERVICE_NAME, ACCESSEE_CREDENTIAL_ID_STR, ACCESSEE_STATUS,
        ACCESSEE_SESSION_KEY_ID, ACCESSEE_SESSION_KEY_TIMESTAMP, accesseeKeyById, accesseeRows);
    if (ret != DP_SUCCESS) {
        HILOGE("collect accessee rows failed");
        return ret;
    }
    std::map<int64_t, int64_t> canonicalAccesser;
    BuildCanonicalMap(accesserRows, canonicalAccesser);
    std::map<int64_t, int64_t> canonicalAccessee;
    BuildCanonicalMap(accesseeRows, canonicalAccessee);

    std::shared_ptr<ResultSet> resultSet = store.QuerySql(SELECT_ACCESS_CONTROL_TABLE,
        std::vector<ValueObject> {});
    if (resultSet == nullptr) {
        HILOGE("resultSet is nullptr");
        return DP_GET_RESULTSET_FAIL;
    }
    std::vector<ValuesBucket> updates;
    std::vector<int64_t> aclIds;
    while (resultSet->GoToNextRow() == DP_SUCCESS) {
        RowEntity rowEntity;
        if (resultSet->GetRow(rowEntity) != DP_SUCCESS) {
            HILOGE("GetRow failed");
            resultSet->Close();
            return DP_GET_RESULTSET_FAIL;
        }
        int64_t accesserId = rowEntity.Get(ACCESSER_ID);
        int64_t accesseeId = rowEntity.Get(ACCESSEE_ID);
        SubjectSessionKey accesserKey;
        auto accesserIt = accesserKeyById.find(accesserId);
        if (accesserIt != accesserKeyById.end()) {
            accesserKey = accesserIt->second;
        }
        SubjectSessionKey accesseeKey;
        auto accesseeIt = accesseeKeyById.find(accesseeId);
        if (accesseeIt != accesseeKeyById.end()) {
            accesseeKey = accesseeIt->second;
        }
        int64_t newAccesserId = canonicalAccesser.count(accesserId) > 0 ? canonicalAccesser[accesserId] : accesserId;
        int64_t newAccesseeId =
            canonicalAccessee.count(accesseeId) > 0 ? canonicalAccessee[accesseeId] : accesseeId;
        ValuesBucket values;
        values.PutLong(ACCESSER_ID, newAccesserId);
        values.PutLong(ACCESSEE_ID, newAccesseeId);
        values.PutInt(ACL_ACCESSER_SESSION_KEY_ID, accesserKey.sessionKeyId);
        values.PutLong(ACL_ACCESSER_SK_TIMESTAMP, accesserKey.skTimeStamp);
        values.PutInt(ACL_ACCESSEE_SESSION_KEY_ID, accesseeKey.sessionKeyId);
        values.PutLong(ACL_ACCESSEE_SK_TIMESTAMP, accesseeKey.skTimeStamp);
        updates.push_back(values);
        aclIds.push_back(rowEntity.Get(ACCESS_CONTROL_ID));
    }
    resultSet->Close();
    for (size_t i = 0; i < updates.size(); ++i) {
        int32_t changedRows = 0;
        int32_t updateRet = store.Update(changedRows, ACCESS_CONTROL_TABLE, updates[i], ACCESSCONTROLID_EQUAL_CONDITION,
            std::vector<ValueObject> { ValueObject(aclIds[i]) });
        if (updateRet != NativeRdb::E_OK) {
            HILOGE("lift session key to acl failed, ret : %{public}d", updateRet);
            return DP_RDBADAPTER_UPDATE_FAIL;
        }
    }
    HILOGI("lift session key to acl finished, acl count : %{public}zu, accesser subjects : %{public}zu, "
        "accessee subjects : %{public}zu", updates.size(), accesserRows.size(), accesseeRows.size());
    return DP_SUCCESS;
}

int32_t OpenCallback::DeleteCarDeviceAcl(RdbStore &store)
{
    std::lock_guard<std::mutex> lock(rdbStoreMtx_);
    // DEVICE_TYPE_CAR is 0x83 (131) in device_manager; an ACL with a car device on either side
    // is a phone <-> car ACL and is removed.
    std::set<int64_t> carAccesserIds;
    int32_t ret = CollectCarDeviceIds(store, SELECT_ACCESSER_TABLE, ACCESSER_ID, ACCESSER_EXTRA_DATA,
        carAccesserIds);
    if (ret != DP_SUCCESS) {
        HILOGE("collect car accesser ids failed");
        return ret;
    }
    std::set<int64_t> carAccesseeIds;
    ret = CollectCarDeviceIds(store, SELECT_ACCESSEE_TABLE, ACCESSEE_ID, ACCESSEE_EXTRA_DATA, carAccesseeIds);
    if (ret != DP_SUCCESS) {
        HILOGE("collect car accessee ids failed");
        return ret;
    }
    if (carAccesserIds.empty() && carAccesseeIds.empty()) {
        HILOGI("no car device acl found, skip");
        return DP_SUCCESS;
    }
    std::shared_ptr<ResultSet> resultSet = store.QuerySql(SELECT_ACCESS_CONTROL_TABLE,
        std::vector<ValueObject> {});
    if (resultSet == nullptr) {
        HILOGE("resultSet is nullptr");
        return DP_GET_RESULTSET_FAIL;
    }
    std::vector<int64_t> aclIdsToDelete;
    std::set<std::string> trustDeviceIdsTouched;
    while (resultSet->GoToNextRow() == DP_SUCCESS) {
        RowEntity rowEntity;
        if (resultSet->GetRow(rowEntity) != DP_SUCCESS) {
            HILOGE("GetRow failed");
            resultSet->Close();
            return DP_GET_RESULTSET_FAIL;
        }
        int64_t accesserId = rowEntity.Get(ACCESSER_ID);
        int64_t accesseeId = rowEntity.Get(ACCESSEE_ID);
        if (carAccesserIds.count(accesserId) == 0 && carAccesseeIds.count(accesseeId) == 0) {
            continue;
        }
        // The same account trust relationship is established by the account, not by the car
        // service binding, so it is kept. Only the ACLs left by the test phase are removed.
        int32_t bindType = rowEntity.Get(BIND_TYPE);
        if (bindType == ACL_BIND_TYPE_SAME_ACCOUNT) {
            continue;
        }
        aclIdsToDelete.push_back(rowEntity.Get(ACCESS_CONTROL_ID));
        trustDeviceIdsTouched.insert(rowEntity.Get(TRUST_DEVICE_ID));
    }
    resultSet->Close();
    for (int64_t aclId : aclIdsToDelete) {
        int32_t deleteRows = 0;
        int32_t deleteRet = store.Delete(deleteRows, ACCESS_CONTROL_TABLE, ACCESSCONTROLID_EQUAL_CONDITION,
            std::vector<ValueObject> { ValueObject(aclId) });
        if (deleteRet != NativeRdb::E_OK) {
            HILOGE("delete car device acl failed, ret : %{public}d", deleteRet);
            return DP_RDBADAPTER_DELETE_FAIL;
        }
    }
    HILOGI("delete car device acl finished, count : %{public}zu, car accesser : %{public}zu, car accessee : "
        "%{public}zu", aclIdsToDelete.size(), carAccesserIds.size(), carAccesseeIds.size());
    ret = DeleteCarTrustDevice(store, trustDeviceIdsTouched);
    if (ret != DP_SUCCESS) {
        HILOGE("DeleteCarTrustDevice failed");
        return ret;
    }
    return DP_SUCCESS;
}

int32_t OpenCallback::DeleteCarTrustDevice(RdbStore &store, const std::set<std::string> &trustDeviceIds)
{
    if (trustDeviceIds.empty()) {
        return DP_SUCCESS;
    }
    int32_t deletedCount = 0;
    for (const auto &trustDeviceId : trustDeviceIds) {
        // A trust device whose ACLs have all been removed (no same account relationship left)
        // is no longer trusted, so its trust_device_table row is removed with the ACLs.
        std::shared_ptr<ResultSet> aclResultSet = store.QuerySql(
            SELECT_ACCESS_CONTROL_TABLE_WHERE_TRUSTDEVICEID, std::vector<ValueObject> { ValueObject(trustDeviceId) });
        if (aclResultSet == nullptr) {
            HILOGE("aclResultSet is nullptr");
            return DP_GET_RESULTSET_FAIL;
        }
        int32_t rowCount = ROWCOUNT_INIT;
        if (aclResultSet->GetRowCount(rowCount) != DP_SUCCESS) {
            HILOGE("GetRowCount failed");
            aclResultSet->Close();
            return DP_GET_RESULTSET_FAIL;
        }
        aclResultSet->Close();
        if (rowCount != 0) {
            continue;
        }
        int32_t deleteRows = 0;
        int32_t deleteRet = store.Delete(deleteRows, TRUST_DEVICE_TABLE, DEVICEID_EQUAL_CONDITION,
            std::vector<ValueObject> { ValueObject(trustDeviceId) });
        if (deleteRet != NativeRdb::E_OK) {
            HILOGE("delete car trust device failed, ret : %{public}d", deleteRet);
            return DP_RDBADAPTER_DELETE_FAIL;
        }
        deletedCount += deleteRows;
    }
    HILOGI("delete car trust device finished, count : %{public}d", deletedCount);
    return DP_SUCCESS;
}

int32_t OpenCallback::CollectCarDeviceIds(RdbStore &store, const std::string& selectSql, const std::string& idColumn,
    const std::string& extraDataColumn, std::set<int64_t> &carDeviceIds)
{
    std::shared_ptr<ResultSet> resultSet = store.QuerySql(selectSql, std::vector<ValueObject> {});
    if (resultSet == nullptr) {
        HILOGE("resultSet is nullptr");
        return DP_GET_RESULTSET_FAIL;
    }
    while (resultSet->GoToNextRow() == DP_SUCCESS) {
        RowEntity rowEntity;
        if (resultSet->GetRow(rowEntity) != DP_SUCCESS) {
            HILOGE("GetRow failed");
            resultSet->Close();
            return DP_GET_RESULTSET_FAIL;
        }
        std::string extraData = rowEntity.Get(extraDataColumn);
        if (!IsCarDeviceExtraData(extraData)) {
            continue;
        }
        carDeviceIds.insert(rowEntity.Get(idColumn));
    }
    resultSet->Close();
    return DP_SUCCESS;
}

bool OpenCallback::IsCarDeviceExtraData(const std::string& extraData)
{
    if (extraData.empty()) {
        return false;
    }
    cJSON* json = cJSON_Parse(extraData.c_str());
    if (json == nullptr || !cJSON_IsObject(json)) {
        if (json != nullptr) {
            cJSON_Delete(json);
        }
        return false;
    }
    cJSON* deviceTypeItem = cJSON_GetObjectItemCaseSensitive(json, ACL_DEVICE_TYPE_KEY);
    bool isCar = false;
    if (deviceTypeItem != nullptr && !cJSON_IsInvalid(deviceTypeItem)) {
        if (cJSON_IsNumber(deviceTypeItem)) {
            isCar = static_cast<int32_t>(deviceTypeItem->valuedouble) == ACL_DEVICE_TYPE_CAR;
        } else if (cJSON_IsString(deviceTypeItem) && deviceTypeItem->valuestring != nullptr) {
            isCar = std::atoi(deviceTypeItem->valuestring) == ACL_DEVICE_TYPE_CAR;
        }
    }
    cJSON_Delete(json);
    return isCar;
}

int32_t OpenCallback::DeleteOrphanAccesserAccessee(RdbStore &store)
{
    std::lock_guard<std::mutex> lock(rdbStoreMtx_);
    if (store.ExecuteSql(DELETE_ORPHAN_ACCESSER_SQL) != NativeRdb::E_OK) {
        HILOGE("delete orphan accesser failed");
        return DP_RDBADAPTER_DELETE_FAIL;
    }
    if (store.ExecuteSql(DELETE_ORPHAN_ACCESSEE_SQL) != NativeRdb::E_OK) {
        HILOGE("delete orphan accessee failed");
        return DP_RDBADAPTER_DELETE_FAIL;
    }
    return DP_SUCCESS;
}

int32_t OpenCallback::AddAclColumnThreeToFour(RdbStore &store)
{
    std::lock_guard<std::mutex> lock(rdbStoreMtx_);
    const std::vector<std::tuple<std::string, std::string, std::string>> aclColumns = {
        { BIZ, ACL_COLUMN_TYPE_TEXT, ALTER_TABLE_ACCESS_CONTROL_ADD_COLUMN_BIZ },
        { ACL_SERVICE_ID, ACL_COLUMN_TYPE_TEXT, ALTER_TABLE_ACCESS_CONTROL_ADD_COLUMN_SERVICE_ID },
        { ACL_ACCESSER_SESSION_KEY_ID, ACL_COLUMN_TYPE_INTEGER,
            ALTER_TABLE_ACCESS_CONTROL_ADD_COLUMN_ACCESSER_SESSION_KEY_ID },
        { ACL_ACCESSER_SK_TIMESTAMP, ACL_COLUMN_TYPE_INTEGER,
            ALTER_TABLE_ACCESS_CONTROL_ADD_COLUMN_ACCESSER_SK_TIMESTAMP },
        { ACL_ACCESSEE_SESSION_KEY_ID, ACL_COLUMN_TYPE_INTEGER,
            ALTER_TABLE_ACCESS_CONTROL_ADD_COLUMN_ACCESSEE_SESSION_KEY_ID },
        { ACL_ACCESSEE_SK_TIMESTAMP, ACL_COLUMN_TYPE_INTEGER,
            ALTER_TABLE_ACCESS_CONTROL_ADD_COLUMN_ACCESSEE_SK_TIMESTAMP },
    };
    for (const auto& column : aclColumns) {
        int32_t errCode = DP_SUCCESS;
        bool isExistColumn = ProfileUtils::IsExistColumn(store, ACCESS_CONTROL_TABLE, std::get<0>(column),
            std::get<1>(column), errCode);
        if (errCode != DP_SUCCESS) {
            HILOGE("check column %{public}s failed, errCode : %{public}d", std::get<0>(column).c_str(), errCode);
            return errCode;
        }
        if (isExistColumn) {
            HILOGI("column %{public}s already exists, skip add column", std::get<0>(column).c_str());
            continue;
        }
        if (store.ExecuteSql(std::get<2>(column)) != NativeRdb::E_OK) {
            HILOGE("add column %{public}s to acl table failed", std::get<0>(column).c_str());
            return DP_CREATE_TABLE_FAIL;
        }
    }
    return DP_SUCCESS;
}

int32_t OpenCallback::BackfillServiceIdColumn(RdbStore &store)
{
    std::lock_guard<std::mutex> lock(rdbStoreMtx_);
    std::shared_ptr<ResultSet> resultSet = store.QuerySql(SELECT_ACCESS_CONTROL_TABLE,
        std::vector<ValueObject> {});
    if (resultSet == nullptr) {
        HILOGE("resultSet is nullptr");
        return DP_GET_RESULTSET_FAIL;
    }
    int32_t rowCount = ROWCOUNT_INIT;
    if (resultSet->GetRowCount(rowCount) != DP_SUCCESS) {
        HILOGE("GetRowCount failed");
        resultSet->Close();
        return DP_GET_RESULTSET_FAIL;
    }
    int32_t backfillCount = 0;
    while (resultSet->GoToNextRow() == DP_SUCCESS) {
        RowEntity rowEntity;
        if (resultSet->GetRow(rowEntity) != DP_SUCCESS) {
            HILOGE("GetRow failed");
            resultSet->Close();
            return DP_GET_RESULTSET_FAIL;
        }
        int64_t accessControlId = rowEntity.Get(ACCESS_CONTROL_ID);
        std::string extraData = rowEntity.Get(EXTRA_DATA);
        std::string serviceId = ParseServiceIdFromExtraData(extraData);
        if (serviceId.empty()) {
            continue;
        }
        ValuesBucket values;
        values.PutString(ACL_SERVICE_ID, serviceId);
        int32_t changedRows = 0;
        int32_t ret = store.Update(changedRows, ACCESS_CONTROL_TABLE, values, ACCESSCONTROLID_EQUAL_CONDITION,
            std::vector<ValueObject> { ValueObject(accessControlId) });
        if (ret != NativeRdb::E_OK) {
            HILOGE("backfill serviceId failed, accessControlId : %{public}ld, ret : %{public}d",
                static_cast<long>(accessControlId), ret);
            resultSet->Close();
            return DP_RDBADAPTER_UPDATE_FAIL;
        }
        backfillCount++;
    }
    resultSet->Close();
    HILOGI("backfill serviceId finished, count : %{public}d", backfillCount);
    return DP_SUCCESS;
}

std::string OpenCallback::ParseServiceIdFromExtraData(const std::string& extraData)
{
    if (extraData.empty()) {
        return "";
    }
    cJSON* json = cJSON_Parse(extraData.c_str());
    if (json == nullptr || !cJSON_IsObject(json)) {
        if (json != nullptr) {
            cJSON_Delete(json);
        }
        return "";
    }
    cJSON* serviceIdItem = cJSON_GetObjectItemCaseSensitive(json, ACL_SERVICE_ID.c_str());
    std::string serviceId;
    if (serviceIdItem != nullptr && !cJSON_IsInvalid(serviceIdItem)) {
        if (cJSON_IsString(serviceIdItem) && (serviceIdItem->valuestring != nullptr)) {
            serviceId = serviceIdItem->valuestring;
        } else if (cJSON_IsNumber(serviceIdItem)) {
            serviceId = std::to_string(static_cast<int64_t>(serviceIdItem->valuedouble));
        }
    }
    cJSON_Delete(json);
    return serviceId;
}

int32_t OpenCallback::DeleteOrphanAcl(RdbStore &store)
{
    std::lock_guard<std::mutex> lock(rdbStoreMtx_);
    if (store.ExecuteSql(DELETE_ORPHAN_ACCESS_CONTROL_SQL) != NativeRdb::E_OK) {
        HILOGE("delete orphan acl failed");
        return DP_CREATE_TABLE_FAIL;
    }
    return DP_SUCCESS;
}

int32_t OpenCallback::DropAndRebuildIndex(RdbStore& store)
{
    std::lock_guard<std::mutex> lock(rdbStoreMtx_);
    if (store.ExecuteSql(DROP_OLD_UNIQUE_INDEX_ON_ACER) != NativeRdb::E_OK) {
        HILOGE("delete old unique index to acer table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    if (store.ExecuteSql(DROP_OLD_UNIQUE_INDEX_ON_ACEE) != NativeRdb::E_OK) {
        HILOGE("delete old unique index to acee table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    // Data at this stage still has one accesser/accessee row per session key, so the legacy
    // index definitions (which include the session key id) must be kept until the 3->4 step.
    if (store.ExecuteSql(CREATE_ACCESSER_TABLE_UNIQUE_INDEX_SQL_V3) != NativeRdb::E_OK) {
        HILOGE("create new unique index to acer table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    if (store.ExecuteSql(CREATE_ACCESSEE_TABLE_UNIQUE_INDEX_SQL_V3) != NativeRdb::E_OK) {
        HILOGE("create new unique index to acee table failed");
        return DP_CREATE_TABLE_FAIL;
    }
    return DP_SUCCESS;
}
} // namespace DistributedDeviceProfile
} // namespace OHOS

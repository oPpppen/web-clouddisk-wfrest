#include "OssManager.h"

const char* accessKeyId = getenv("ALIBABA_CLOUD_ACCESS_KEY_ID");
const char* accessKeySecret = getenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET");

//初始化静态成员变量
OssManager *OssManager::instance_ = nullptr;
std::mutex OssManager::mutex_;

OssManager *OssManager::get_instance() {
  if (!instance_) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!instance_) {

      instance_ = new OssManager();
    }
  }
  return instance_;
}

void OssManager::destroy_instance() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (instance_) {
    delete instance_;
    instance_ = nullptr;

    //释放SDK资源
    AlibabaCloud::OSS::ShutdownSdk();
  }
}

OssManager::OssManager() {

  //初始化SDK
  AlibabaCloud::OSS::InitializeSdk();

  std::string endpoint = "oss-cn-wuhan-lr.aliyuncs.com";
  std::string region = "cn-wuhan";
  
  AlibabaCloud::OSS::ClientConfiguration conf;
  client_ = std::make_unique<AlibabaCloud::OSS::OssClient>(
      endpoint, accessKeyId, accessKeySecret, conf);
  client_->SetRegion(region);
}

bool OssManager::upload_object(const std::string &bucketName,
                               const std::string &object,
                               const std::string &file) {
  auto outcome = client_->PutObject(bucketName, object, file);
  return outcome.isSuccess();
}

bool OssManager::upload_object(const std::string &bucketName,
                               const std::string &object,
                               std::shared_ptr<std::iostream> content) {
  auto outcome = client_->PutObject(bucketName, object, content);
  return outcome.isSuccess();
}
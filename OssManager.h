#pragma once
#include<alibabacloud/oss/OssClient.h>
#include <mutex>
#include <memory>

//单例
class OssManager
{
public:

static OssManager* get_instance();
static void destroy_instance();

//上传到云
bool upload_object(const std::string& bucketName,const std::string& object,const std::string& file);
bool upload_object(const std::string&bucketName,const std::string& object,std::shared_ptr<std::iostream> content);

//禁止拷贝构造和复制操作
OssManager(const OssManager&)=delete;
OssManager& operator=(const OssManager&)=delete;

private:
    OssManager();
    ~OssManager(){};

    static OssManager* instance_;
    static std::mutex mutex_;
    std::unique_ptr<AlibabaCloud::OSS::OssClient> client_;
};


#include "CloudDiskServer.h"
#include "CryptoUtil.h"
#include "common.h"
#include <iostream>
#include <nlohmann/json.hpp>
#include <wfrest/PathUtil.h>
#include <workflow/HttpUtil.h>
#include <workflow/MySQLResult.h>
#include <workflow/mysql_types.h>

using namespace std;
using namespace std::placeholders;
using namespace wfrest;
using namespace protocol;
using json = nlohmann::json;

static const string DatabaseURL =
    "mysql://root:1234@localhost/wfrest_web_clouddisk";
static const int RetryMax = 3;

void filelist_callback(HttpResp *resp, MySQLResultCursor *cursor) {
  /* MySQL任务失败 */
  if (cursor->get_cursor_status() != MYSQL_STATUS_GET_RESULT) {
    resp->set_status(HttpStatusInternalServerError);
    resp->String(R"({"status":"error","message":"内部服务器错误"})");
    return;
  }

  /* 任务执行成功 */
  vector<MySQLCell> record;

  json result;
  result["status"]= "success";
  result["message"]= "获取文件列表成功";
  
  json data;
  
  json files=json::array();
  while (cursor->fetch_row(record)) {
     json file;
    file["fileId"] = record[0].as_int();
    file["filename"] = record[1].as_string();
    file["size"] = record[2].as_int();
    file["createdAt"] = record[3].as_string();
    file["updatedAt"] = record[4].as_string();
    files.push_back(std::move(file));
  }
  data["files"]=files;
  result["data"]=data;
resp->add_header_pair("Content-Type", "application/json");
  
  //cout<<result.dump(2)<<endl;


resp->String(result.dump(2));

//using json = nlohmann::json后,resp->Json(xxx),xxx应该为string类型
//resp->Json(result);

}

void signin_callback(HttpResp *resp, string password, WFMySQLTask *task) {
  /* MySQL任务失败 */
  if (task->get_state() != WFT_STATE_SUCCESS ||
      task->get_resp()->get_packet_type() == MYSQL_PACKET_ERROR) {
    resp->set_status(HttpStatusInternalServerError);
    resp->String(R"({"status":"error","message":"数据库错误"})");
    return;
  }

  // MySQL任务执行成功
  MySQLResultCursor cursor{task->get_resp()};
  std::vector<MySQLCell> record;

  if (!cursor.fetch_row(record)) {
    /* 用户不存在：空结果集 */
    resp->set_status(HttpStatusBadRequest);
    resp->String(R"({"status":"error","message":"用户不存在"})");
    return;
  }

  User user;
  user.id = record[0].as_int();
  user.username = record[1].as_string();
  user.hashedPassword = record[2].as_string();
  user.salt = record[3].as_string();
  user.createdAt = record[4].as_datetime();
#ifdef DEBUG
  cout << "User{ id: " << user.id << ", username: " << user.username
       << ", hashedPassword: " << user.hashedPassword << ", salt: " << user.salt
       << ", createdAt: " << user.createdAt << " }" << end;
#endif
  string hashcode1 = CryptoUtil::hash_password(password, user.salt);
#ifdef DEBUG
  std::cout << "generated hashcode: " << hashcode1 << "\n";
#endif
  if (hashcode1 == user.hashedPassword) {
    nlohmann::json json;
    json["status"] = "success";
    json["message"] = "登录成功";

    nlohmann::json data;
    data["accessToken"] = CryptoUtil::generate_token(user);
    data["tokenType"] = "Bearer";

    nlohmann::json userinfo;
    userinfo["userId"] = user.id;
    userinfo["username"] = user.username;
    data["user"] = userinfo;

    // data["Location"] = "/static/view/home.html"; /* 跳转到用户中心页面 */

    json["data"] = data;
    resp->String(json.dump(2));
    return;
  }
  // 用户名或密码错误
  resp->set_status(HttpStatusBadRequest);
  resp->String(R"({"status":"error","message":"用户名或密码错误"})");
  return;
}

void CloudDiskServer::register_routes() {
  // 设置静态资源的路由
  register_www_module();
  register_auth_module();
  register_user_module();
  register_file_module();
  // ...
}

void CloudDiskServer::register_www_module() {
  server_.Static("/", "./www/index.html");
  server_.Static("/static", "./www/static");
}

void CloudDiskServer::register_auth_module() {
  //注册
  server_.POST("/api/v1/auth/register", [](const HttpReq *req, HttpResp *resp) {
    if (req->content_type() != APPLICATION_JSON) {
      resp->set_status(HttpStatusBadRequest);
      resp->String(R"({"status":"error","message":"格式有误"})");
      return;
    }
    //解析json数据，获取用户名和密码
    json j;
    j = json::parse(req->body());
    string username = j["username"];
    string password = j["password"];
    string confirm = j["confirm"];

#ifdef DEBUG
    cout << "[INFO] username: " << username << ", password: " << password
         << endl; /* 调试信息 */
#endif
    // 2. 校验用户名和密码(用户名是否在黑名单内，密码是否符合强度要求...)
    // 这些校验可能前端也会做 (提升用户体验)
    // 但是后端永远不要相信前端传过来的数据
    // (因为很容易绕过前端，直接给后端发发送请求，比如用 curl)
    if (username == "" || password == "") {
      resp->set_status(HttpStatusBadRequest);
      resp->String(R"({"status":"error","message":"用户名和密码不能为空"})");
      return;
    }
    if (password != confirm) {
      resp->set_status(HttpStatusBadRequest);
      resp->String(R"({"status":"error","message":"两次输入的密码不一致"})");
      return;
    }

    // 3.校验通过后，创建MySQL任务，将用户名和密码插入到MySQL数据库
    string salt = CryptoUtil::generate_salt();
    string hashcode = CryptoUtil::hash_password(password, salt);
    string sql = "INSERT INTO tbl_user (username, password, salt) VALUES ('" +
                 username + "', '" + hashcode + "', '" + salt + "')";
    cout << "[SQL] " << sql << endl; /* 日志 */

    resp->MySQL(DatabaseURL, sql, [resp](MySQLResultCursor *cursor) {
      if (cursor->get_cursor_status() != MYSQL_STATUS_OK) {
        resp->set_status(HttpStatusConflict);
        resp->String(R"({"status":"error","message":"用户名已存在"})");
        return;
      }
      // resp->set_status(HttpStatusCreated);
      resp->String(R"({"status":"success","message":"注册成功"})");
    });
  });

  //登录
  server_.POST("/api/v1/auth/login", [](const HttpReq *req, HttpResp *resp,
                                        SeriesWork *series) {
    if (req->content_type() != APPLICATION_JSON) {
      resp->set_status(HttpStatusBadRequest); /* 400 Bad Request */
      resp->String(R"({"status":"error","message":"格式有误"})");
      return;
    }

    //解析json数据，获取用户名和密码
    json j;
    j = json::parse(req->body());
    string username = j["username"];
    string password = j["password"];

#ifdef DEBUG
    cout << "[INFO] username: " << username << ", password: " << password
         << endl; /* 调试信息 */
#endif
    // 2. 校验用户名和密码(用户名是否在黑名单内，密码是否符合强度要求...)
    // 这些校验可能前端也会做 (提升用户体验)
    // 但是后端永远不要相信前端传过来的数据
    // (因为很容易绕过前端，直接给后端发发送请求，比如用 curl)
    if (username == "" || password == "") {
      resp->set_status(HttpStatusBadRequest);
      resp->String(R"({"status":"error","message":"用户名和密码不能为空"})");
      return;
    }
    // 3.校验通过后，创建MySQL任务，将用户名和密码插入到MySQL数据库
    string sql =
        "SELECT * FROM tbl_user WHERE username='" + username + "' AND tomb=0";
    cout << "[SQL] " << sql << endl; /* 日志 */

    WFMySQLTask *task = WFTaskFactory::create_mysql_task(
        DatabaseURL, RetryMax, std::bind(signin_callback, resp, password, _1));
    task->get_req()->set_query(sql);

    series->push_back(task);
  });
}

void CloudDiskServer::register_user_module() {
  //获取当前用户信息
  server_.GET("/api/v1/user/me", [](const HttpReq *req, HttpResp *resp) {
    // string username = req->query("username"l);
    string auth = req->header("Authorization");
    string token;

    const string prefix = "Bearer ";
    if (auth.compare(0, prefix.size(), prefix) == 0) {
      token = auth.substr(prefix.size()); // 跳过前 7 个字符
    } else {
      cout << "未按格式：Bearer xxx传输token值" << endl;
    }

#ifdef DEBUG
    cout << "username: " << username << "token: " << token << endl;
#endif
    // 校验Token
    User user;
    if (!CryptoUtil::verify_token(token, user)) {
      resp->set_status(HttpStatusBadRequest);
      resp->String(R"({"status":"error","message":"Token无效"})");
      return;
    }

    nlohmann::json json;
    json["status"] = "success";
    json["message"] = "获取个人信息成功";

    nlohmann::json data;
    data["userId"] = user.id;
    data["username"] = user.username;
    data["createdAt"] = user.createdAt;

    json["data"] = data;
    resp->String(json.dump(2));
  });
}
void CloudDiskServer::register_file_module() {
  //文件查询
  server_.GET("/api/v1/files", [](const HttpReq *req, HttpResp *resp) {
    string auth = req->header("Authorization");
    string token;

    const string prefix = "Bearer ";
    if (auth.compare(0, prefix.size(), prefix) == 0) {
      token = auth.substr(prefix.size()); // 跳过前 7 个字符
    } else {
        resp->String(R"({"status":"error","message":"未按格式Bearer xxx传输token值"})");
        return;
    }

    // 2. 校验请求参数 (这里只是简单输出)
#ifdef DEBUG
    
#endif
    // 3. 校验Token
    User user;
    if (!CryptoUtil::verify_token(token, user)) {
      resp->set_status(HttpStatusUnauthorized);
      resp->String(R"({"status":"error","message":"无效的访问令牌"})");
      return;
    }
    // 4. 构建SQL语句，查询数据库
    string sql = "SELECT id,filename, size, created_at, last_update "
                 "FROM tbl_file WHERE uid=" +
                 std::to_string(user.id);

    cout << "[SQL] " << sql << endl;

    resp->MySQL(DatabaseURL, sql, std::bind(filelist_callback, resp, _1));
  });

  //文件上传
  server_.POST("/api/v1/files", [](const HttpReq *req, HttpResp *resp) {
   
    string auth = req->header("Authorization");
    string token;

    const string prefix = "Bearer ";
    if (auth.compare(0, prefix.size(), prefix) == 0) {
      token = auth.substr(prefix.size()); // 跳过前 7 个字符
    } else {
        resp->String(R"({"status":"error","message":"未按格式Bearer xxx传输token值"})");
        return;
    }

    // 2. 校验token
    User user{};
    if (!CryptoUtil::verify_token(token, user)) {
      resp->set_status(HttpStatusUnauthorized);
      resp->String(R"({"status":"error","message":"无效的访问令牌"})");
      return;
    }

    // 3. 处理文件
    if (req->content_type() != MULTIPART_FORM_DATA) {
      resp->set_status(HttpStatusBadRequest);
      resp->String(R"({"status":"error","message":"请求格式有误"})");
      return;
    }
    // using Form = std::map<std::string, std::pair<std::string, std::string>>
    Form &form = req->form();
    for (const auto &[_, file] : form) {
      const auto &[filename, content] = file;
      string hashcode =
          CryptoUtil::generate_hashcode(content.c_str(), content.size());

      string directory =
          "files/" + user.username + "/"; /* 为每个用户单独创建一个文件夹 */

      // access测试文件是否可以访问, F_OK用来判断文件是否存在
      if (access(directory.c_str(), F_OK) == -1) {
        // 如果文件夹不存在，则创建文件夹
        mkdir(directory.c_str(), 0777);
      }

      string filepath = directory + PathUtil::base(filename);
#ifdef DEBUG
      cout << "filepath: " << filepath << endl;
#endif
      int fd = open(filepath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0666);
      if (fd < 0) {
        cout<<"错误的filepath:"<<filepath<<endl;
        resp->set_status(HttpStatusInternalServerError);
        resp->String(R"({"status":"error","message":"内部服务器错误"})");
        return;
      }
      // 写入文件
      write(fd, content.c_str(), content.size());
      close(fd);

      // [OSS备份]

      // 写`tbl_file`表
      string sql =
          "REPLACE INTO tbl_file (uid, filename, hashcode, size) VALUES (" +
          std::to_string(user.id) + ", '" + filename + "', '" + hashcode +
          "', " + std::to_string(content.size()) + ")";

      cout << "[SQL] " << sql << endl;

      resp->MySQL(DatabaseURL, sql, [resp](MySQLResultCursor *cursor) {
        if (cursor->get_cursor_status() != MYSQL_STATUS_OK) {
          resp->set_status(HttpStatusInternalServerError);
          cout<<"sql错误"<<endl;
          resp->String(R"({"status":"error","message":"内部服务器错误"})");
          return;
        }

         resp->String(R"({"status":"ok","message":"上传成功！"})");
        // resp->Redirect("/static/view/home.html", HttpStatusSeeOther);
        //  cout<<"重定向错误"<<endl;
      });
    }
  });

  //文件下载
  server_.GET("/api/v1/file/{id}", [](const HttpReq *req, HttpResp *resp) {
     
    cout<<"运行到文件下载处"<<endl;
    string auth = req->header("Authorization");
     string token;

    const string prefix = "Bearer ";
    if (auth.compare(0, prefix.size(), prefix) == 0) {
      token = auth.substr(prefix.size()); // 跳过前 7 个字符
    } else {
        resp->String(R"({"status":"error","message":"未按格式Bearer xxx传输token值"})");
        return;
    }

    // 2. 校验token
    User user{};
    if (!CryptoUtil::verify_token(token, user)) {
      resp->set_status(HttpStatusUnauthorized);
      resp->String(R"({"status":"error","message":"无效的访问令牌"})");
      return;
    }

    
    //取路径里的id
   string id = req->param("id");
#ifdef DEBUG
    cout << "filename: " << filename << ", filehash: " << filehash
         << ", username: " << username << ", token: " << token << endl;
#endif
     
 string sql = "SELECT filename FROM tbl_file WHERE id=" + id +
                 " AND uid=" + to_string(user.id);

    cout << "[SQL] " << sql << endl;

    resp->MySQL(DatabaseURL, sql, [resp, user](MySQLResultCursor *cursor) {
        if (cursor->get_cursor_status() != MYSQL_STATUS_GET_RESULT) {
            resp->set_status(HttpStatusInternalServerError);
            resp->String(R"({"errmsg":"111内部服务器错误"})");
           
            cout<<"执行sql语句,查文件处发生错误"<<endl;
             return;
        }

        vector<MySQLCell> record;
        if (!cursor->fetch_row(record)) {
            resp->set_status(HttpStatusNotFound);
            resp->String(R"({"errmsg":"404 Not Found"})");

             cout<<"查sql返回结果集处发生错误"<<endl;
            return;
        }

        string filename = record[0].as_string();

    string filepath = "files/" + user.username + "/" + PathUtil::base(filename);
#ifdef DEBUG
    cout << "filepath: " << filepath << endl;
#endif
    resp->set_header_pair("Content-Disposition",
                          "attachment; filename=" + filename);

                          cout<<"开始下载文件"<<endl;
    resp->File(filepath);
  });

});


}

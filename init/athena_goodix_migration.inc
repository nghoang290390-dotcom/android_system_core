namespace athena_goodix_adapter {
struct Hooks {
 std::string old_label;
 bool policy(int a,int b){
  fscrypt_get_policy_ex_arg x{},y{};x.policy_size=sizeof(x.policy);y.policy_size=sizeof(y.policy);
  return ioctl(a,FS_IOC_GET_ENCRYPTION_POLICY_EX,&x)==0&&ioctl(b,FS_IOC_GET_ENCRYPTION_POLICY_EX,&y)==0&&
   x.policy.version==FSCRYPT_POLICY_V2&&y.policy.version==FSCRYPT_POLICY_V2&&
   x.policy_size==sizeof(fscrypt_policy_v2)&&y.policy_size==x.policy_size&&!memcmp(&x.policy.v2,&y.policy.v2,sizeof(fscrypt_policy_v2));
 }
 bool label_old(int fd){char* p=nullptr;if(fgetfilecon(fd,&p)<0)return false;old_label=p;freecon(p);
  if(old_label!="u:object_r:system_data_file:s0"&&old_label!="u:object_r:fingerprint_vendor_data_file:s0")return false;
  return old_label=="u:object_r:fingerprint_vendor_data_file:s0"||fsetfilecon(fd,"u:object_r:fingerprint_vendor_data_file:s0")==0;}
 bool undo_old(int fd){return !old_label.empty()&&fsetfilecon(fd,old_label.c_str())==0;}
 bool label_dest(int fd){if(selinux_android_restorecon("/data/vendor/goodix",SELINUX_ANDROID_RESTORECON_RECURSE|SELINUX_ANDROID_RESTORECON_FORCE))return false;char* p=nullptr;if(fgetfilecon(fd,&p)<0)return false;bool ok=!strcmp(p,"u:object_r:fingerprint_vendor_data_file:s0");freecon(p);return ok;}
 bool label_link(){char* p=nullptr;if(lgetfilecon("/data/goodix",&p)<0)return false;bool ok=!strcmp(p,"u:object_r:athena_goodix_legacy_link:s0");freecon(p);return ok;}
 bool stop_after_move(){return false;}bool stop_before_link(){return false;}
};
}
static Result<void> do_athena_goodix_migrate(const BuiltinArguments&) {
 if(android::base::GetProperty("ro.product.device", "")!="athena")return {};
 athena_goodix::Fd data(open("/data",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
 if(data.n<0)return Error()<<"Athena Goodix: data unavailable";
 athena_goodix::Fd vendor(openat(data.n,"vendor",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
 if(vendor.n<0)return Error()<<"Athena Goodix: vendor data unavailable";
 athena_goodix_adapter::Hooks h;
 auto result=athena_goodix::migrate(data.n,vendor.n,"/data/vendor/goodix",1000,1000,h);
 if(result!="READY")return Error()<<"Athena Goodix: "<<result;
 if(!android::base::SetProperty("sys.athena.goodix.ready", "1"))return Error()<<"Athena Goodix: READY property failed";
 LOG(INFO)<<"Athena Goodix: READY";
 return {};
}

// AUTO22 host-tested filesystem core; Android adapter is a separate candidate.
#pragma once
#include <cerrno>
#include <cstring>
#include <string>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <dirent.h>
#include <linux/fs.h>
namespace athena_goodix {
struct Fd { int n; explicit Fd(int x):n(x){} ~Fd(){if(n>=0)close(n);} Fd(const Fd&)=delete; };
enum Kind { Missing, Directory, Link, Other, Failed };
inline Kind kind(int d,const char* n,struct stat* st){
 if(fstatat(d,n,st,AT_SYMLINK_NOFOLLOW))return errno==ENOENT?Missing:Failed;
 return S_ISDIR(st->st_mode)?Directory:S_ISLNK(st->st_mode)?Link:Other;
}
inline bool exact_link(int d,const std::string& expected){
 char buf[512]; ssize_t n=readlinkat(d,"goodix",buf,sizeof(buf));
 return n>=0 && static_cast<size_t>(n)==expected.size() && !memcmp(buf,expected.data(),expected.size());
}
inline bool same_inode(const struct stat&a,const struct stat&b){return a.st_dev==b.st_dev&&a.st_ino==b.st_ino;}
// Reject mounts, symlinks, special files, hardlinks, and unexpectedly large trees.
inline bool scan(int d,dev_t dev,unsigned depth,unsigned& count){
 if(depth>16||count>10000)return false;
 int copy=dup(d); if(copy<0)return false; DIR* dir=fdopendir(copy); if(!dir){close(copy);return false;}
 bool ok=true; for(;;){errno=0;dirent* e=readdir(dir);if(!e){if(errno)ok=false;break;}
 if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
 struct stat st{}; if(++count>10000||fstatat(d,e->d_name,&st,AT_SYMLINK_NOFOLLOW)||st.st_dev!=dev){ok=false;break;}
 if(S_ISDIR(st.st_mode)){Fd sub(openat(d,e->d_name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));struct stat actual{};
 if(sub.n<0||fstat(sub.n,&actual)||!same_inode(st,actual)||!scan(sub.n,dev,depth+1,count)){ok=false;break;}}
 else if(!S_ISREG(st.st_mode)||st.st_nlink!=1){ok=false;break;}
 }closedir(dir);return ok;
}
// Hooks: verify policy, relabel old root, undo root label, recursively relabel destination,
// check alias label. Calls must run before fingerprint clients; not a concurrency lock.
template<class Hooks> std::string migrate(int data,int vendor,const std::string& alias,uid_t uid,gid_t gid,Hooks& h){
 struct stat dp{},vp{},a{},b{}; if(fstat(data,&dp)||fstat(vendor,&vp)||dp.st_dev!=vp.st_dev)return "HOLD_PARENT";
 Kind x=kind(data,"goodix",&a), y=kind(vendor,"goodix",&b);
 if(x==Failed||y==Failed||x==Other||y==Other||y==Link||(x==Directory&&y==Directory))return "HOLD_CONFLICT";
 if(x==Link&&(y!=Directory||!exact_link(data,alias)))return "HOLD_LINK";
 auto checked=[&](int parent,const struct stat& expected)->int{
  int f=openat(parent,"goodix",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);struct stat s{};unsigned count=0;
  if(f<0)return -1;
  if(fstat(f,&s)||!same_inode(s,expected)||s.st_dev!=vp.st_dev||s.st_uid!=uid||s.st_gid!=gid||(s.st_mode&07777)!=0700||!scan(f,s.st_dev,0,count)||!h.policy(f,vendor)){close(f);return -1;}
  return f;
 };
 if(x==Directory){
  Fd old(checked(data,a));if(old.n<0)return "HOLD_OLD_METADATA";
  if(!h.label_old(old.n))return "HOLD_OLD_LABEL";
  // Recheck identity immediately before the rename. No copy/delete fallback.
  struct stat now{}; if(kind(data,"goodix",&now)!=Directory||!same_inode(now,a)){h.undo_old(old.n);return "HOLD_SOURCE_CHANGED";}
  if(syscall(SYS_renameat2,data,"goodix",vendor,"goodix",RENAME_NOREPLACE)){bool ok=h.undo_old(old.n);return ok?"HOLD_RENAME":"HOLD_RENAME_RESTORE_LABEL";}
  if(fsync(data)||fsync(vendor))return "HOLD_SYNC_AFTER_RENAME";
  if(h.stop_after_move())return "INTERRUPTED_AFTER_RENAME";
  if(kind(vendor,"goodix",&b)!=Directory||!same_inode(b,a))return "HOLD_DEST_IDENTITY";
 } else if(x==Missing&&y==Missing){
  if(mkdirat(vendor,"goodix",0700))return "HOLD_MKDIR";
  Fd fresh(openat(vendor,"goodix",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
  if(fresh.n<0||!h.policy(fresh.n,vendor)||fchown(fresh.n,uid,gid)||fchmod(fresh.n,0700)||fsync(fresh.n)||fsync(vendor))return "HOLD_FRESH_METADATA";
  if(kind(vendor,"goodix",&b)!=Directory)return "HOLD_FRESH_STAT";
 }
 // A crash between mkdir and fchown leaves an empty root-owned directory.
 // Never repair a nonempty or unexpected directory, and never delete data.
 if(x==Missing && y==Directory && b.st_uid==0 && b.st_gid==0 && uid!=0 && (b.st_mode&07777)==0700){
  Fd f(openat(vendor,"goodix",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
  struct stat s{};unsigned count=0;
  if(f.n<0||fstat(f.n,&s)||!same_inode(s,b)||s.st_dev!=vp.st_dev||!scan(f.n,s.st_dev,0,count)||count!=0||!h.label_dest(f.n)||!h.policy(f.n,vendor))return "HOLD_FRESH_RECOVERY";
  if(fchown(f.n,uid,gid)||fsync(f.n)||fsync(vendor)||kind(vendor,"goodix",&b)!=Directory||!same_inode(s,b))return "HOLD_FRESH_RECOVERY";
 }
 Fd dest(checked(vendor,b));if(dest.n<0)return "HOLD_DEST_METADATA";
 if(!h.label_dest(dest.n))return "HOLD_DEST_LABEL";
 if(fsync(dest.n)||fsync(vendor))return "HOLD_DEST_SYNC";
 if(h.stop_before_link())return "INTERRUPTED_BEFORE_LINK";
 struct stat n{};Kind current=kind(data,"goodix",&n);
 if(current==Missing){if(symlinkat(alias.c_str(),data,"goodix"))return "HOLD_SYMLINK";}
 else if(current!=Link||!exact_link(data,alias))return "HOLD_ALIAS_CONFLICT";
 if(!exact_link(data,alias)||!h.label_link()||fsync(data))return "HOLD_ALIAS_VERIFY";
 return "READY";
}
} // namespace

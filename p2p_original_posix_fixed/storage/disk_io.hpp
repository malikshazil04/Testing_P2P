#pragma once
// Small POSIX storage helpers. No new libraries.
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <filesystem>
#include <fcntl.h>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace p2p::storage::disk {
namespace fs=std::filesystem;
inline bool safe_basename(const std::string& name){
    if(name.empty()||name.size()>240||name=="."||name==".."||name.find_first_of("/\\:")!=std::string::npos)return false;
    return std::all_of(name.begin(),name.end(),[](unsigned char c){return c>=32&&c!=127;});
}
inline void private_dir(const fs::path& path){
    fs::create_directories(path);
    if(fs::is_symlink(fs::symlink_status(path))||!fs::is_directory(path)||::chmod(path.c_str(),0700))
        throw std::runtime_error("unsafe data directory: "+path.string());
}
struct Fd{
    int fd=-1;
    explicit Fd(int n):fd(n){}
    ~Fd(){if(fd>=0)::close(fd);}
    Fd(const Fd&)=delete;
    Fd& operator=(const Fd&)=delete;
};
inline void sync_dir(const fs::path& path){
    Fd d(::open((path.empty()?fs::path("."):path).c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
    if(d.fd<0||::fsync(d.fd)!=0)throw std::runtime_error("directory sync failed");
}
inline std::vector<uint8_t> read(const fs::path& p,size_t cap){
    Fd f(::open(p.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK));
    struct stat st{};
    if(f.fd<0||::fstat(f.fd,&st)||!S_ISREG(st.st_mode)||st.st_size<0||uint64_t(st.st_size)>cap)
        throw std::runtime_error("unsafe/missing/oversized file: "+p.string());
    std::vector<uint8_t> b(static_cast<size_t>(st.st_size));
    size_t pos=0;
    while(pos<b.size()){
        auto n=::read(f.fd,b.data()+pos,b.size()-pos);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)throw std::runtime_error("file changed/read failed");
        pos+=size_t(n);
    }
    uint8_t extra=0;ssize_t r;
    do{r=::read(f.fd,&extra,1);}while(r<0&&errno==EINTR);
    if(r!=0)throw std::runtime_error("file changed");
    return b;
}
inline void write_all(int fd,const uint8_t* b,size_t len){
    while(len){
        ssize_t n=::write(fd,b,len);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)throw std::runtime_error("disk write failed");
        b+=n;len-=size_t(n);
    }
}
struct Temp {
    fs::path path;
    Fd file;
    explicit Temp(const fs::path& destination):path(destination.parent_path()/".p2p-tmp-XXXXXX"),file(-1){
        std::string name=path.string();
        file.fd=::mkstemp(name.data());
        if(file.fd<0)throw std::runtime_error("cannot create temporary file");
        path=name;
    }
    ~Temp(){if(!path.empty())::unlink(path.c_str());}
    void commit(const fs::path& dest,bool replace){
        if(::fsync(file.fd)!=0)throw std::runtime_error("file sync failed");
        int r=::close(file.fd);file.fd=-1;
        if(r!=0)throw std::runtime_error("close failed");
        if(replace){if(::rename(path.c_str(),dest.c_str()))throw std::runtime_error("rename failed");}
        else {
            if(::link(path.c_str(),dest.c_str()))throw std::runtime_error("output exists or cannot be created");
            if(::unlink(path.c_str()))throw std::runtime_error("temporary cleanup failed");
        }
        path.clear();
        sync_dir(dest.parent_path());
    }
};
inline uint64_t chunk_usage(const fs::path& root){
    uint64_t total=0;
    for(const auto& e:fs::directory_iterator(root)){
        std::error_code ec;
        if(e.is_symlink(ec)||!e.is_regular_file(ec))continue;
        auto n=e.path().filename().string();
        if(n.size()>=75&&n.substr(64,7)=="_chunk_"&&e.path().extension()==".bin"){
            auto size=e.file_size(ec);
            if(!ec){if(UINT64_MAX-total<size)return UINT64_MAX;total+=size;}
        }
    }
    return total;
}
inline void atomic_write(const fs::path& p,const std::vector<uint8_t>& b,bool replace=true){
    Temp temp(p);
    write_all(temp.file.fd,b.data(),b.size());
    temp.commit(p,replace);
}
}

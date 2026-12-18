#include "file_chunker.hpp"
#include "disk_io.hpp"
#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <limits>
#include "auth.hpp"
#include <sstream>
#include <stdexcept>

namespace p2p::storage {

FileChunker::FileChunker(uint32_t chunk_size) : chunk_size_(chunk_size) {
    if (chunk_size_ != DEFAULT_CHUNK_SIZE) {
        throw std::invalid_argument("original file protocol uses 64 KiB chunks");
    }
}

Sha256Hash FileChunker::compute_sha256(const uint8_t* data, std::size_t len) {
    return p2p::sha256(data, len);
}

Sha256Hash FileChunker::compute_file_sha256(const std::filesystem::path& file_path) {
    p2p::Sha256 hash;
    std::ifstream input(file_path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("Unable to open file for hashing: " + file_path.string());
    }

    std::array<char, 64 * 1024> buffer{};
    while (input) {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const auto count = input.gcount();
        if (count > 0) hash.update(reinterpret_cast<const uint8_t*>(buffer.data()), static_cast<size_t>(count));
    }
    if (!input.eof()) {
        throw std::runtime_error("Failed while reading file for hashing: " + file_path.string());
    }

    return hash.finish();
}

std::string FileChunker::hash_to_hex(const Sha256Hash& hash) {
    static constexpr char hex_digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(hash.size() * 2);
    for (const auto byte : hash) {
        result.push_back(hex_digits[(byte >> 4) & 0x0f]);
        result.push_back(hex_digits[byte & 0x0f]);
    }
    return result;
}

FileMetadata FileChunker::split_file(
    const std::filesystem::path& source_path,
    const std::filesystem::path& chunk_store_dir
) const {
    if (!std::filesystem::exists(source_path) || std::filesystem::is_symlink(std::filesystem::symlink_status(source_path)) || !std::filesystem::is_regular_file(source_path)) {
        throw std::invalid_argument("Source path must be an existing regular file");
    }
    const auto file_size = std::filesystem::file_size(source_path);
    if (file_size < MIN_SHARED_FILE_SIZE) {
        throw std::invalid_argument("File is smaller than the minimum shareable size");
    }

    if(file_size>MAX_SHARED_FILE_SIZE)throw std::invalid_argument("file exceeds 128 MiB limit");
    if(!disk::safe_basename(source_path.filename().string()))throw std::invalid_argument("unsafe filename");
    disk::private_dir(chunk_store_dir);
    auto usage=disk::chunk_usage(chunk_store_dir);
    if(usage>MAX_STORE_BYTES||file_size>MAX_STORE_BYTES-usage)throw std::runtime_error("storage quota exceeded; existing chunks retained");
    const auto chunk_count = file_size / chunk_size_ + (file_size % chunk_size_ != 0);
    if (chunk_count > std::numeric_limits<uint32_t>::max()) {
        throw std::overflow_error("File requires too many chunks");
    }

    FileMetadata meta{};
    meta.file_id = compute_file_sha256(source_path);
    meta.filename = source_path.filename().string();
    meta.file_size = file_size;
    meta.chunk_size = chunk_size_;
    meta.total_chunks = static_cast<uint32_t>(chunk_count);
    meta.chunk_hashes.reserve(meta.total_chunks);
    meta.chunks.reserve(meta.total_chunks);

    std::filesystem::create_directories(chunk_store_dir);
    std::ifstream input(source_path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("Unable to open source file: " + source_path.string());
    }

    // Stage source chunks until the second complete hash matches the first.
    auto stage=chunk_store_dir/".p2p-import-XXXXXX";
    std::string stage_name=stage.string();
    if(!::mkdtemp(stage_name.data()))throw std::runtime_error("cannot create import staging directory");
    stage=stage_name;
    struct Cleanup{std::filesystem::path path;~Cleanup(){std::error_code ec;std::filesystem::remove_all(path,ec);}} cleanup{stage};
    p2p::Sha256 whole;
    uint64_t bytes_remaining = file_size;
    for (uint32_t index = 0; index < meta.total_chunks; ++index) {
        const auto bytes_to_read = static_cast<std::size_t>(std::min<uint64_t>(bytes_remaining, chunk_size_));
        std::vector<uint8_t> chunk(bytes_to_read);
        input.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(bytes_to_read));
        if (input.gcount() != static_cast<std::streamsize>(bytes_to_read)) {
            throw std::runtime_error("Source file changed or could not be read completely");
        }

        const auto chunk_hash = compute_sha256(chunk.data(), chunk.size());
        whole.update(chunk.data(),chunk.size());
        disk::atomic_write(chunk_path(stage,meta.file_id,index),chunk,false);
        meta.chunk_hashes.push_back(chunk_hash);
        meta.chunks.push_back(ChunkInfo{index, static_cast<uint32_t>(chunk.size()), chunk_hash});
        bytes_remaining -= bytes_to_read;
    }
    if (bytes_remaining != 0 || input.peek() != std::char_traits<char>::eof()) {
        throw std::runtime_error("Source file changed while it was being split");
    }
    if(whole.finish()!=meta.file_id)throw std::runtime_error("source changed during share");
    for(uint32_t i=0;i<meta.total_chunks;++i){
        auto src=chunk_path(stage,meta.file_id,i),dst=chunk_path(chunk_store_dir,meta.file_id,i);
        if(::rename(src.c_str(),dst.c_str()))throw std::runtime_error("cannot commit source chunk");
    }
    disk::sync_dir(chunk_store_dir);
    return meta;
}

bool FileChunker::verify_chunk(
    const std::vector<uint8_t>& chunk_data,
    const Sha256Hash& expected_hash
) {
    return compute_sha256(chunk_data.data(), chunk_data.size()) == expected_hash;
}

bool FileChunker::reassemble_file(
    const FileMetadata& meta,
    const std::filesystem::path& chunk_store_dir,
    const std::filesystem::path& output_path,
    std::string* error
) const {
    const auto fail = [&](const std::string& message) {
        if (error) *error = message;
        return false;
    };
    if (error) error->clear();
    if (meta.total_chunks == 0 || meta.chunk_hashes.size() != meta.total_chunks) {
        return fail("invalid metadata: chunk hash count does not match total chunks");
    }

    try {
        if(!meta.is_valid())return fail("invalid metadata");
        if(std::filesystem::exists(output_path)){
            if(!std::filesystem::is_symlink(std::filesystem::symlink_status(output_path))&&
               std::filesystem::is_regular_file(output_path)&&std::filesystem::file_size(output_path)==meta.file_size&&
               compute_file_sha256(output_path)==meta.file_id)return true;
            return fail("output exists; choose a different filename");
        }
        if(!output_path.parent_path().empty())std::filesystem::create_directories(output_path.parent_path());
        disk::Temp output(output_path);
        p2p::Sha256 whole;
        uint64_t written=0;
        for(uint32_t i=0;i<meta.total_chunks;++i){
            const size_t expected=static_cast<size_t>(std::min<uint64_t>(meta.chunk_size,meta.file_size-written));
            auto chunk=disk::read(chunk_path(chunk_store_dir,meta.file_id,i),expected);
            if(chunk.size()!=expected||!verify_chunk(chunk,meta.chunk_hashes[i]))return fail("chunk SHA-256/size mismatch at index "+std::to_string(i));
            whole.update(chunk.data(),chunk.size());
            disk::write_all(output.file.fd,chunk.data(),chunk.size());
            written+=chunk.size();
        }
        if(written!=meta.file_size||whole.finish()!=meta.file_id)return fail("whole-file SHA-256 mismatch");
        output.commit(output_path,false);
        return true;
    }catch(const std::exception& e){return fail(std::string("reassembly failed: ")+e.what());}
}

std::filesystem::path FileChunker::chunk_path(
    const std::filesystem::path& chunk_store_dir,
    const Sha256Hash& file_id,
    uint32_t chunk_index
) const {
    return chunk_store_dir / (hash_to_hex(file_id) + "_chunk_" + std::to_string(chunk_index) + ".bin");
}

} // namespace p2p::storage

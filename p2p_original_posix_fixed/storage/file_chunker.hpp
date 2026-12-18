#pragma once

#include "file_metadata.hpp"
#include <filesystem>
#include <string>
#include <vector>

namespace p2p::storage {

class FileChunker {
public:
    explicit FileChunker(uint32_t chunk_size = DEFAULT_CHUNK_SIZE);

    static Sha256Hash compute_sha256(const uint8_t* data, std::size_t len);
    static Sha256Hash compute_file_sha256(const std::filesystem::path& file_path);
    static std::string hash_to_hex(const Sha256Hash& hash);

    FileMetadata split_file(
        const std::filesystem::path& source_path,
        const std::filesystem::path& chunk_store_dir
    ) const;

    static bool verify_chunk(
        const std::vector<uint8_t>& chunk_data,
        const Sha256Hash& expected_hash
    );

    bool reassemble_file(
        const FileMetadata& meta,
        const std::filesystem::path& chunk_store_dir,
        const std::filesystem::path& output_path,
        std::string* error = nullptr
    ) const;

private:
    uint32_t chunk_size_;

    std::filesystem::path chunk_path(
        const std::filesystem::path& chunk_store_dir,
        const Sha256Hash& file_id,
        uint32_t chunk_index
    ) const;
};

} // namespace p2p::storage

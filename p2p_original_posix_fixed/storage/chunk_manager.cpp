#include "disk_io.hpp"
#include "file_metadata.hpp"
#include "auth.hpp"
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <system_error>
#include <vector>

namespace p2p::storage {

// Stores each file's chunks in a separate directory. File identifiers are
// hex-encoded so they cannot introduce path separators or traversal segments.
class ChunkManager {
public:
	explicit ChunkManager(std::filesystem::path root) : root_(std::move(root)) {
		disk::private_dir(root_);
	}

	bool storeChunk(const std::string& fileId, std::uint32_t index,
					const std::vector<std::uint8_t>& data) {
        if(fileId.empty()||fileId.size()>64||index>=MAX_FILE_CHUNKS||data.empty()||data.size()>DEFAULT_CHUNK_SIZE)return false;
        std::lock_guard<std::mutex> lock(mutex_);
        try{disk::private_dir(fileDirectory(fileId));disk::atomic_write(chunkPath(fileId,index),data);return true;}
        catch(const std::exception&){return false;}
	}

	std::optional<std::vector<std::uint8_t>> loadChunk(
		const std::string& fileId, std::uint32_t index) const {
        if(fileId.empty()||fileId.size()>64||index>=MAX_FILE_CHUNKS)return std::nullopt;
        std::lock_guard<std::mutex> lock(mutex_);
        try{
            if(std::filesystem::is_symlink(std::filesystem::symlink_status(fileDirectory(fileId))))return std::nullopt;
            return disk::read(chunkPath(fileId,index),DEFAULT_CHUNK_SIZE);
        }catch(const std::exception&){return std::nullopt;}
	}

	bool hasChunk(const std::string& fileId, std::uint32_t index) const {
		std::lock_guard<std::mutex> lock(mutex_);
		std::error_code error;
		if(fileId.empty()||fileId.size()>64||index>=MAX_FILE_CHUNKS||std::filesystem::is_symlink(std::filesystem::symlink_status(fileDirectory(fileId))))return false;
		const bool exists = std::filesystem::is_regular_file(
			chunkPath(fileId, index), error);
		return exists && !error;
	}

	bool deleteChunk(const std::string& fileId, std::uint32_t index) {
		std::lock_guard<std::mutex> lock(mutex_);
		std::error_code error;
		if(fileId.empty()||fileId.size()>64||index>=MAX_FILE_CHUNKS||std::filesystem::is_symlink(std::filesystem::symlink_status(fileDirectory(fileId))))return false;
		const bool removed = std::filesystem::remove(chunkPath(fileId, index), error);
		return removed && !error;
	}

	std::vector<std::uint32_t> listChunks(const std::string& fileId) const {
		std::vector<std::uint32_t> indices;
		std::lock_guard<std::mutex> lock(mutex_);
		std::error_code error;
		const auto directory = fileDirectory(fileId);
		if(fileId.empty()||fileId.size()>64||std::filesystem::is_symlink(std::filesystem::symlink_status(directory))||!std::filesystem::is_directory(directory,error)||error)return indices;

		for (std::filesystem::directory_iterator it(directory, error), end;
			 !error && it != end; it.increment(error)) {
			if (!it->is_regular_file(error) || error) {
				error.clear();
				continue;
			}
			const auto name = it->path().filename().string();
			constexpr char prefix[] = "chunk_";
			constexpr char suffix[] = ".bin";
			if (name.size() <= sizeof(prefix) - 1 + sizeof(suffix) - 1 ||
				name.compare(0, sizeof(prefix) - 1, prefix) != 0 ||
				name.compare(name.size() - (sizeof(suffix) - 1),
							 sizeof(suffix) - 1, suffix) != 0) {
				continue;
			}

			const auto number = name.substr(sizeof(prefix) - 1,
				name.size() - (sizeof(prefix) - 1) - (sizeof(suffix) - 1));
			try {
				std::size_t parsed = 0;
				const auto value = std::stoull(number, &parsed);
				if (parsed == number.size() &&
					value < MAX_FILE_CHUNKS) {
					indices.push_back(static_cast<std::uint32_t>(value));
				}
			} catch (...) {
				// Ignore files that do not contain a valid chunk index.
			}
		}
		return indices;
	}

	bool assembleFile(const std::string& fileId, std::uint32_t chunkCount,
					  const std::filesystem::path& destination) const {
        // The utility can assemble only an expected full SHA-256 content identifier.
        if(fileId.size()!=64||fileId.find_first_not_of("0123456789abcdef")!=std::string::npos||!chunkCount||chunkCount>MAX_FILE_CHUNKS)return false;
        std::lock_guard<std::mutex> lock(mutex_);
        try{
            if(std::filesystem::is_symlink(std::filesystem::symlink_status(fileDirectory(fileId))))return false;
            if(destination.has_parent_path())std::filesystem::create_directories(destination.parent_path());
            disk::Temp out(destination);p2p::Sha256 hash;
            for(uint32_t i=0;i<chunkCount;++i){
                auto b=disk::read(chunkPath(fileId,i),DEFAULT_CHUNK_SIZE);
                if(b.empty())return false;
                hash.update(b.data(),b.size());disk::write_all(out.file.fd,b.data(),b.size());
            }
            std::ostringstream digest;digest<<std::hex<<std::setfill('0');
            for(auto byte:hash.finish())digest<<std::setw(2)<<unsigned(byte);
            if(digest.str()!=fileId)return false;
            out.commit(destination,false);return true;
        }catch(const std::exception&){return false;}
	}

private:

	static std::string encodeFileId(const std::string& fileId) {
		std::ostringstream encoded;
		encoded << std::hex << std::setfill('0');
		for (const unsigned char byte : fileId) {
			encoded << std::setw(2) << static_cast<unsigned int>(byte);
		}
		return encoded.str();
	}

	std::filesystem::path fileDirectory(const std::string& fileId) const {
		return root_ / encodeFileId(fileId);
	}

	std::filesystem::path chunkPath(const std::string& fileId,
									std::uint32_t index) const {
		return fileDirectory(fileId) / ("chunk_" + std::to_string(index) + ".bin");
	}

	std::filesystem::path root_;
	mutable std::mutex mutex_;
};

} // namespace p2p::storage

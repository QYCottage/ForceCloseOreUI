#include "api/memory/Hook.h"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <nlohmann/json.hpp>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <vector>

namespace fs = std::filesystem;
#if _WIN32

#include <string>
#include <vector>
#include <windows.h>

#endif

#if __arm__
#include <unistd.h>
extern "C" int __wrap_getpagesize() { return sysconf(_SC_PAGESIZE); }

#endif

#if __arm__ || __aarch64__
#include "jni.h"
#include <android/log.h>
#include <dlfcn.h>

static std::atomic<JavaVM *> javaVm{nullptr};

#define LOGI(...)                                                              \
  __android_log_print(ANDROID_LOG_INFO, "LeviLogger", __VA_ARGS__)
#define LOGE(...)                                                              \
  __android_log_print(ANDROID_LOG_ERROR, "LeviLogger", __VA_ARGS__)

namespace {

bool clearJavaException(JNIEnv *env) {
  if (!env || !env->ExceptionCheck())
    return false;
  env->ExceptionClear();
  return true;
}

std::string getJStringUtf(JNIEnv *env, jstring value) {
  if (!env || !value)
    return {};

  const char *cstr = env->GetStringUTFChars(value, nullptr);
  if (!cstr) {
    clearJavaException(env);
    return {};
  }

  std::string result(cstr);
  env->ReleaseStringUTFChars(value, cstr);
  return result;
}

JavaVM *getMinecraftJavaVm() {
#if __aarch64__
  const auto address = reinterpret_cast<uintptr_t>(memory::resolveIdentifier(
      "? ? ? ? 00 ? ? F9 C0 03 5F D6 ? ? ? ? 00 ? ? F9 C0 03 5F D6 "
      "E1 03 00 AA ? ? ? ? ? ? ? 91 ? ? ? ? ? ? ? ? 29 ? ? 39"));
  if (address == 0 || (address & 3) != 0)
    return nullptr;

  uint32_t adrp = 0;
  uint32_t store = 0;
  std::memcpy(&adrp, reinterpret_cast<const void *>(address), sizeof(adrp));
  std::memcpy(&store, reinterpret_cast<const void *>(address + 4), sizeof(store));
  if ((adrp & 0x9F00001F) != 0x90000008 ||
      (store & 0xFFC003FF) != 0xF9000100)
    return nullptr;

  int64_t pages = ((adrp >> 5) & 0x7FFFF) * 4 + ((adrp >> 29) & 3);
  if (pages & (1LL << 20))
    pages -= 1LL << 21;

  const auto slot = (address & ~uintptr_t{0xFFF}) + pages * 4096 +
                    ((store >> 10) & 0xFFF) * 8;
  JavaVM *vm = nullptr;
  std::memcpy(&vm, reinterpret_cast<const void *>(slot), sizeof(vm));
  return vm;
#else
  return nullptr;
#endif
}

JavaVM *getJavaVm() {
  if (auto *vm = javaVm.load(std::memory_order_acquire))
    return vm;

  JavaVM *vm = getMinecraftJavaVm();
  if (!vm) {
    using GetCreatedJavaVMs = jint (*)(JavaVM **, jsize, jsize *);
    auto getCreatedJavaVMs = reinterpret_cast<GetCreatedJavaVMs>(
        dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs"));
    if (getCreatedJavaVMs) {
      jsize count = 0;
      if (getCreatedJavaVMs(&vm, 1, &count) != JNI_OK || count == 0)
        vm = nullptr;
    }
  }
  if (vm)
    javaVm.store(vm, std::memory_order_release);
  return vm;
}

class ScopedJNIEnv {
public:
  ScopedJNIEnv() : vm(getJavaVm()) {
    if (!vm)
      return;
    const jint status = vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_4);
    if (status == JNI_EDETACHED) {
      attached = vm->AttachCurrentThread(&env, nullptr) == JNI_OK;
      if (!attached)
        env = nullptr;
    } else if (status != JNI_OK) {
      env = nullptr;
    }
  }

  ~ScopedJNIEnv() {
    if (attached)
      vm->DetachCurrentThread();
  }

  ScopedJNIEnv(const ScopedJNIEnv &) = delete;
  ScopedJNIEnv &operator=(const ScopedJNIEnv &) = delete;

  JNIEnv *get() const { return env; }

private:
  JavaVM *vm = nullptr;
  JNIEnv *env = nullptr;
  bool attached = false;
};

}

jobject getGlobalContext(JNIEnv *env) {
  if (!env)
    return nullptr;

  jclass activity_thread = env->FindClass("android/app/ActivityThread");
  if (clearJavaException(env) || !activity_thread)
    return nullptr;

  jmethodID current_activity_thread =
      env->GetStaticMethodID(activity_thread, "currentActivityThread",
                             "()Landroid/app/ActivityThread;");
  if (clearJavaException(env) || !current_activity_thread) {
    env->DeleteLocalRef(activity_thread);
    return nullptr;
  }

  jobject at =
      env->CallStaticObjectMethod(activity_thread, current_activity_thread);
  if (clearJavaException(env) || !at) {
    env->DeleteLocalRef(activity_thread);
    return nullptr;
  }

  jmethodID get_application = env->GetMethodID(
      activity_thread, "getApplication", "()Landroid/app/Application;");
  if (clearJavaException(env) || !get_application) {
    env->DeleteLocalRef(at);
    env->DeleteLocalRef(activity_thread);
    return nullptr;
  }

  jobject context = env->CallObjectMethod(at, get_application);
  if (clearJavaException(env)) {
    context = nullptr;
  }

  env->DeleteLocalRef(at);
  env->DeleteLocalRef(activity_thread);
  return context;
}

std::string getAbsolutePath(JNIEnv *env, jobject file) {
  if (!env || !file)
    return {};

  jclass file_class = env->GetObjectClass(file);
  if (clearJavaException(env) || !file_class)
    return {};

  jmethodID get_abs_path =
      env->GetMethodID(file_class, "getAbsolutePath", "()Ljava/lang/String;");
  if (clearJavaException(env) || !get_abs_path) {
    env->DeleteLocalRef(file_class);
    return {};
  }

  auto jstr = (jstring)env->CallObjectMethod(file, get_abs_path);
  if (clearJavaException(env) || !jstr) {
    env->DeleteLocalRef(file_class);
    return {};
  }

  std::string result = getJStringUtf(env, jstr);
  env->DeleteLocalRef(jstr);
  env->DeleteLocalRef(file_class);
  return result;
}

std::string getPackageName(JNIEnv *env, jobject context) {
  if (!env || !context)
    return {};

  jclass context_class = env->GetObjectClass(context);
  if (clearJavaException(env) || !context_class)
    return {};

  jmethodID get_pkg_name =
      env->GetMethodID(context_class, "getPackageName", "()Ljava/lang/String;");
  if (clearJavaException(env) || !get_pkg_name) {
    env->DeleteLocalRef(context_class);
    return {};
  }

  auto jstr = (jstring)env->CallObjectMethod(context, get_pkg_name);
  if (clearJavaException(env) || !jstr) {
    env->DeleteLocalRef(context_class);
    return {};
  }

  std::string result = getJStringUtf(env, jstr);
  env->DeleteLocalRef(jstr);
  env->DeleteLocalRef(context_class);
  return result;
}

std::string getInternalStoragePath(JNIEnv *env) {
  if (!env)
    return {};

  jclass env_class = env->FindClass("android/os/Environment");
  if (clearJavaException(env) || !env_class)
    return {};

  jmethodID get_storage_dir = env->GetStaticMethodID(
      env_class, "getExternalStorageDirectory", "()Ljava/io/File;");
  if (clearJavaException(env) || !get_storage_dir) {
    env->DeleteLocalRef(env_class);
    return {};
  }

  jobject storage_dir = env->CallStaticObjectMethod(env_class, get_storage_dir);
  if (clearJavaException(env) || !storage_dir) {
    env->DeleteLocalRef(env_class);
    return {};
  }

  std::string result = getAbsolutePath(env, storage_dir);
  env->DeleteLocalRef(storage_dir);
  env->DeleteLocalRef(env_class);
  return result;
}

std::string GetModsFilesPath(JNIEnv *env) {
  jobject app_context = getGlobalContext(env);
  if (!app_context) {
    return "";
  }
  auto package_name = getPackageName(env, app_context);
  env->DeleteLocalRef(app_context);
  if (package_name.empty())
    return "";

  std::transform(
      package_name.begin(), package_name.end(), package_name.begin(),
      [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

  std::string storage_path = getInternalStoragePath(env);
  if (storage_path.empty())
    return "";

  return (fs::path(storage_path) / "Android" / "data" / package_name / "mods")
      .string();
}

#if __aarch64__
SKY_STATIC_HOOK(
    LegacyJavaVmHook, memory::HookPriority::Normal,
    std::initializer_list<const char *>(
        {"? ? ? D1 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? "
         "91 ? ? ? D5 ? ? ? F9 ? ? ? F8 ? ? ? 39 ? ? ? 34 ? ? ? 12"}),
    int, void *_this, JavaVM *vm) {

  if (vm)
    javaVm.store(vm, std::memory_order_release);
  return origin(_this, vm);
}
#endif

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *) {
  javaVm.store(vm, std::memory_order_release);
  return JNI_VERSION_1_4;
}

#endif

class OreUIConfig {
public:
    void *mUnknown1;
    void *mUnknown2;
    std::function<bool()> mUnknown3;
    std::function<bool()> mUnknown4;
};

class OreUi {
public:
    std::unordered_map<std::string, OreUIConfig> mConfigs;
};

#if __aarch64__
static_assert(sizeof(std::function<bool()>) == 0x30);
static_assert(offsetof(OreUIConfig, mUnknown3) == 0x10);
static_assert(offsetof(OreUIConfig, mUnknown4) == 0x40);
static_assert(sizeof(OreUIConfig) == 0x70);

struct OreUiPattern {
    const char *signature;
    unsigned argumentCount;
};

static constexpr OreUiPattern OREUI_PATTERN[] = {
    {"? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? 91 ? ? ? D1 ? ? ? B9 ? ? ? D5 F7 03 04 AA ? ? ? F9 F6 03 02 2A", 5},
    {"? ? ? D1 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? 91 ? ? ? B9 ? ? ? D5 F9 03 03 2A ? ? ? F9 F4 03 01 AA", 5},
    {"? ? ? D1 ? ? ? A9 ? ? ? F9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? 91 ? ? ? D5 F5 03 03 2A F6 03 02 2A ? ? ? F9 F4 03 01 AA", 6},
    {"? ? ? D1 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? 91 ? ? ? D5 FA 03 03 2A F7 03 02 2A ? ? ? F9 F4 03 01 AA", 6},
    {"? ? ? D1 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? 91 ? ? ? D5 F7 03 05 AA FB 03 03 2A", 6},
    {"? ? ? D1 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? A9 ? ? ? 91 ? ? ? B9 ? ? ? D5 F9 03 03 2A", 6},
};

#elif _WIN32

#include <string>
#include <vector>
#include <windows.h>

struct OreUiPattern {
    const char *signature;
    unsigned argumentCount;
};

static constexpr OreUiPattern OREUI_PATTERN[] = {
    {"55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC ? ? ? ? 48 8D AC 24 ? ? ? ? 48 C7 85 ? ? ? ? ? ? ? ? 44 88 8D ? ? ? ? 45 89 C4", 5},
    {"55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC ? ? ? ? 48 8D AC 24 ? ? ? ? 48 C7 85 ? ? ? ? ? ? ? ? 44 88 8D ? ? ? ? 44 88 85 ? ? ? ? 48 89 D7", 6},
    {"55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC ? ? ? ? 48 8D AC 24 ? ? ? ? 48 C7 85 ? ? ? ? ? ? ? ? 44 88 8D ? ? ? ? 45 89 C6", 5},
};

#endif


namespace {

    using Json = nlohmann::json;

    constexpr char kConfigFileName[] = "config.json";
    constexpr char kModDirName[] = "ForceCloseOreUI";

#if defined(_WIN32)

    std::string getMinecraftModsPath() {
  const char *appDataPath = std::getenv("APPDATA");
  if (!appDataPath || !*appDataPath) {
    printf("Failed to get APPDATA path.\n");
    return "";
  }

  return (fs::path(appDataPath) / "Minecraft Bedrock" / "mods").string();
}

std::string getUWPModsDir() {
  std::string appDataPath = getMinecraftModsPath();
  std::string uwpMods = appDataPath + "\\ForceCloseOreUI\\";
  return uwpMods;
}
#endif

    void logConfigInfo(const std::string &message) {
#if defined(_WIN32)
        std::printf("[ForceCloseOreUI] %s\n", message.c_str());
#elif __arm__ || __aarch64__
        LOGI("%s", message.c_str());
#else
        std::printf("[ForceCloseOreUI] %s\n", message.c_str());
#endif
    }

    void logConfigError(const std::string &message) {
#if defined(_WIN32)
        std::printf("[ForceCloseOreUI] %s\n", message.c_str());
#elif __arm__ || __aarch64__
        LOGE("%s", message.c_str());
#else
        std::printf("[ForceCloseOreUI] %s\n", message.c_str());
#endif
    }

    std::string normalizedPathText(const fs::path &path) {
        return path.lexically_normal().generic_string();
    }

    void appendUniquePath(std::vector<fs::path> &paths, fs::path path) {
        if (path.empty())
            return;

        const std::string normalized = normalizedPathText(path);
        auto duplicated =
                std::any_of(paths.begin(), paths.end(), [&](const fs::path &item) {
                    return normalizedPathText(item) == normalized;
                });
        if (!duplicated)
            paths.emplace_back(std::move(path));
    }

    bool pathExists(const fs::path &path) {
        std::error_code ec;
        return fs::exists(path, ec);
    }

    bool isDirectoryWritable(const fs::path &dir) {
        if (dir.empty())
            return false;

        std::error_code ec;
        fs::create_directories(dir, ec);
        if (ec)
            return false;

        const fs::path test_file = dir / "._perm_test";
        std::ofstream ofs(test_file, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open())
            return false;

        ofs.close();
        fs::remove(test_file, ec);
        return true;
    }

    std::vector<fs::path> getConfigDirCandidates() {
        std::vector<fs::path> paths;
#if defined(_WIN32)
        appendUniquePath(paths, getUWPModsDir());
  appendUniquePath(paths, fs::path("mods") / kModDirName);
#else
#if __arm__ || __aarch64__
        ScopedJNIEnv scoped_env;
        JNIEnv *current_env = scoped_env.get();
  if (current_env) {
    std::string mods_path = GetModsFilesPath(current_env);
    if (!mods_path.empty())
      appendUniquePath(paths, fs::path(mods_path) / kModDirName);
  }
#endif
        appendUniquePath(paths, fs::path("/sdcard/games") / kModDirName);
        appendUniquePath(paths, fs::path("/storage/emulated/0/games") / kModDirName);
#endif
        return paths;
    }

    fs::path selectWritableConfigDir(const std::vector<fs::path> &candidates) {
        for (const auto &dir : candidates) {
            if (isDirectoryWritable(dir))
                return dir;
        }

        if (!candidates.empty())
            return candidates.front();
        return fs::path("mods") / kModDirName;
    }

    struct ConfigFiles {
        fs::path source;
        fs::path target;
    };

    ConfigFiles resolveConfigFiles() {
        std::vector<fs::path> candidates = getConfigDirCandidates();
        fs::path target_dir = selectWritableConfigDir(candidates);
        fs::path target = target_dir / kConfigFileName;

        if (pathExists(target))
            return {target, target};

        for (const auto &dir : candidates) {
            fs::path candidate = dir / kConfigFileName;
            if (pathExists(candidate))
                return {candidate, target};
        }

        return {{}, target};
    }

    std::string trimAscii(std::string value) {
        auto is_space = [](unsigned char c) { return std::isspace(c) != 0; };
        value.erase(value.begin(),
                    std::find_if_not(value.begin(), value.end(), is_space));
        value.erase(std::find_if_not(value.rbegin(), value.rend(), is_space).base(),
                    value.end());
        return value;
    }

    std::optional<bool> parseBoolString(std::string value) {
        value = trimAscii(std::move(value));
        std::transform(
                value.begin(), value.end(), value.begin(),
                [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

        if (value == "true" || value == "1" || value == "yes" || value == "on" ||
            value == "enabled")
            return true;
        if (value == "false" || value == "0" || value == "no" || value == "off" ||
            value == "disabled")
            return false;
        return std::nullopt;
    }

    std::optional<bool> readBoolLike(const Json &value) {
        try {
            if (value.is_boolean())
                return value.get<bool>();
            if (value.is_number_integer())
                return value.get<long long>() != 0;
            if (value.is_number_unsigned())
                return value.get<unsigned long long>() != 0;
            if (value.is_number_float())
                return value.get<double>() != 0.0;
            if (value.is_string())
                return parseBoolString(value.get<std::string>());
            if (value.is_object()) {
                for (std::string_view key :
                        {"value", "enabled", "enable", "state", "default"}) {
                    auto it = value.find(std::string(key));
                    if (it == value.end())
                        continue;
                    if (auto parsed = readBoolLike(*it))
                        return parsed;
                }

                auto disabled = value.find("disabled");
                if (disabled != value.end()) {
                    if (auto parsed = readBoolLike(*disabled))
                        return !*parsed;
                }
            }
        } catch (...) {
        }

        return std::nullopt;
    }

    std::optional<bool> readNamedConfigValue(const Json &root,
                                             const std::string &name) {
        if (root.is_object()) {
            auto direct = root.find(name);
            if (direct != root.end()) {
                if (auto parsed = readBoolLike(*direct))
                    return parsed;
            }

            for (std::string_view key :
                    {"configs", "settings", "toggles", "values", "oreui", "OreUI"}) {
                auto section = root.find(std::string(key));
                if (section == root.end() || !section->is_object())
                    continue;

                auto nested = section->find(name);
                if (nested != section->end()) {
                    if (auto parsed = readBoolLike(*nested))
                        return parsed;
                }
            }
        }

        if (root.is_array()) {
            for (const Json &item : root) {
                if (!item.is_object())
                    continue;

                bool name_matched = false;
                for (std::string_view key : {"name", "key", "id"}) {
                    auto name_node = item.find(std::string(key));
                    if (name_node != item.end() && name_node->is_string() &&
                        name_node->get<std::string>() == name) {
                        name_matched = true;
                        break;
                    }
                }

                if (name_matched) {
                    if (auto parsed = readBoolLike(item))
                        return parsed;
                }
            }
        }

        return std::nullopt;
    }

    struct ConfigDocument {
        Json raw = Json::object();
        Json canonical = Json::object();
        fs::path source;
        fs::path target;
        bool dirty = false;
    };

    ConfigDocument loadConfigDocument() {
        ConfigFiles files = resolveConfigFiles();
        ConfigDocument document;
        document.source = files.source;
        document.target = files.target;
        document.dirty =
                document.source.empty() || normalizedPathText(document.source) !=
                                           normalizedPathText(document.target);

        if (document.source.empty())
            return document;

        try {
            std::ifstream input(document.source, std::ios::binary);
            if (!input.is_open()) {
                document.dirty = true;
                logConfigError("Failed to open config: " + document.source.string());
                return document;
            }

            Json parsed = Json::parse(input, nullptr, false, true);
            if (parsed.is_discarded()) {
                document.dirty = true;
                logConfigError("Invalid config json, rebuilding: " +
                               document.source.string());
                return document;
            }

            document.raw = parsed;
            if (parsed.is_object()) {
                document.canonical = std::move(parsed);
            } else {
                document.dirty = true;
                document.canonical = Json::object();
                logConfigInfo("Legacy non-object config detected, migrating: " +
                              document.source.string());
            }
        } catch (const std::exception &e) {
            document.dirty = true;
            logConfigError(std::string("Failed to read config: ") + e.what());
        } catch (...) {
            document.dirty = true;
            logConfigError("Failed to read config: unknown error");
        }

        return document;
    }

    bool saveConfigDocument(const fs::path &path, const Json &config) {
        if (path.empty())
            return false;

        try {
            std::error_code ec;
            fs::path parent = path.parent_path();
            if (!parent.empty()) {
                fs::create_directories(parent, ec);
                if (ec) {
                    logConfigError("Failed to create config directory: " + parent.string());
                    return false;
                }
            }

            fs::path temp_path = path;
            temp_path += ".tmp";

            {
                std::ofstream output(temp_path, std::ios::binary | std::ios::trunc);
                if (!output.is_open()) {
                    logConfigError("Failed to write config temp file: " +
                                   temp_path.string());
                    return false;
                }

                std::string payload = config.dump(4);
                output.write(payload.data(),
                             static_cast<std::streamsize>(payload.size()));
                output.put('\n');
                output.close();
                if (!output) {
                    logConfigError("Failed to flush config temp file: " +
                                   temp_path.string());
                    return false;
                }
            }

            fs::rename(temp_path, path, ec);
            if (!ec)
                return true;

            ec.clear();
            fs::copy_file(temp_path, path, fs::copy_options::overwrite_existing, ec);
            std::error_code remove_ec;
            fs::remove(temp_path, remove_ec);
            if (ec) {
                logConfigError("Failed to replace config: " + path.string());
                return false;
            }

            return true;
        } catch (const std::exception &e) {
            logConfigError(std::string("Failed to save config: ") + e.what());
        } catch (...) {
            logConfigError("Failed to save config: unknown error");
        }

        return false;
    }

    void setOreUiConfigValue(OreUIConfig &config, bool value) {
        config.mUnknown3 = [value]() { return value; };
        config.mUnknown4 = [value]() { return value; };
    }

    void applyConfig(OreUi &ore_ui) {
        ConfigDocument document = loadConfigDocument();
        bool dirty = document.dirty || !pathExists(document.target);

        if (!document.canonical.is_object()) {
            document.canonical = Json::object();
            dirty = true;
        }

        for (auto &[name, config] : ore_ui.mConfigs) {
            bool value = false;
            bool rewrite_value = false;

            auto existing = document.canonical.find(name);
            if (existing != document.canonical.end()) {
                if (auto parsed = readBoolLike(*existing)) {
                    value = *parsed;
                    rewrite_value = !existing->is_boolean();
                } else {
                    if (auto legacy = readNamedConfigValue(document.raw, name))
                        value = *legacy;
                    rewrite_value = true;
                }
            } else {
                if (auto legacy = readNamedConfigValue(document.raw, name))
                    value = *legacy;
                rewrite_value = true;
            }

            if (rewrite_value) {
                document.canonical[name] = value;
                dirty = true;
            }

            setOreUiConfigValue(config, value);
        }

        if (dirty && !saveConfigDocument(document.target, document.canonical)) {
            logConfigError("Config was applied in memory but could not be saved.");
        }
    }

    void applyConfigSafely(OreUi &oreUi) {
        try {
            applyConfig(oreUi);
        } catch (const std::exception &e) {
            logConfigError(std::string("Failed to apply OreUI config: ") + e.what());
        } catch (...) {
            logConfigError("Failed to apply OreUI config: unknown error");
        }
    }

#if __aarch64__
    using OreUiOriginal5 = void (*)(OreUi &, void *, bool, bool, void *);
    using OreUiOriginal6 = void (*)(OreUi &, void *, void *, void *, void *, void *);

    static memory::FuncPtr oreUiOriginal = nullptr;

    void oreUiDetour5(OreUi &a1, void *a2, bool a3, bool a4, void *a5) {
        reinterpret_cast<OreUiOriginal5>(oreUiOriginal)(a1, a2, a3, a4, a5);
        applyConfigSafely(a1);
    }

    void oreUiDetour6(OreUi &a1, void *a2, void *a3, void *a4, void *a5, void *a6) {
        reinterpret_cast<OreUiOriginal6>(oreUiOriginal)(a1, a2, a3, a4, a5, a6);
        applyConfigSafely(a1);
    }

    struct OreUiHookRegistration {
        memory::FuncPtr target = nullptr;
        memory::FuncPtr detour = nullptr;
        bool registered = false;
        bool legacyJavaVm = false;

        OreUiHookRegistration() {
            for (const auto &pattern : OREUI_PATTERN) {
                target = memory::resolveIdentifier(pattern.signature);
                if (!target)
                    continue;

                if (pattern.argumentCount == 5) {
                    detour = memory::toFuncPtr(&oreUiDetour5);
                } else {
                    legacyJavaVm = LegacyJavaVmHook::hook() == 0;
                    detour = memory::toFuncPtr(&oreUiDetour6);
                }

                registered = memory::hook(target, detour, &oreUiOriginal,
                                          memory::HookPriority::Normal) == 0;
                break;
            }
        }

        ~OreUiHookRegistration() {
            if (registered)
                memory::unhook(target, detour);
            if (legacyJavaVm)
                LegacyJavaVmHook::unhook();
        }
    };

    inline OreUiHookRegistration oreUiHookRegistration;
#elif _WIN32
    using OreUiOriginal5 = void (*)(OreUi &, void *, uint8_t, uint8_t, void *);
    using OreUiOriginal6 = void (*)(OreUi &, void *, void *, void *, void *, void *);

    static memory::FuncPtr oreUiOriginal = nullptr;

    void oreUiDetour5(OreUi &a1, void *a2, uint8_t a3, uint8_t a4, void *a5) {
        reinterpret_cast<OreUiOriginal5>(oreUiOriginal)(a1, a2, a3, a4, a5);
        applyConfigSafely(a1);
    }

    void oreUiDetour6(OreUi &a1, void *a2, void *a3, void *a4, void *a5, void *a6) {
        reinterpret_cast<OreUiOriginal6>(oreUiOriginal)(a1, a2, a3, a4, a5, a6);
        applyConfigSafely(a1);
    }

    struct OreUiHookRegistration {
        memory::FuncPtr target = nullptr;
        memory::FuncPtr detour = nullptr;
        bool registered = false;

        OreUiHookRegistration() {
            for (const auto &pattern : OREUI_PATTERN) {
                target = memory::resolveIdentifier(pattern.signature);
                if (!target)
                    continue;

                detour = pattern.argumentCount == 5
                    ? memory::toFuncPtr(&oreUiDetour5)
                    : memory::toFuncPtr(&oreUiDetour6);
                registered = memory::hook(target, detour, &oreUiOriginal,
                                          memory::HookPriority::Normal) == 0;
                break;
            }
        }

        ~OreUiHookRegistration() {
            if (registered)
                memory::unhook(target, detour);
        }
    };

    inline OreUiHookRegistration oreUiHookRegistration;
#endif

}

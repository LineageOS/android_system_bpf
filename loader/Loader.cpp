/*
 * Copyright (C) 2018 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#define LOG_TAG "BpfLoader"

#include <dirent.h>
#include <elf.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "BpfSyscallWrappers.h"
#include "bpf/ElfObject.h"
#include "bpf/BpfUtils.h"
#include "bpf_map_def.h"
#include "include/libbpf_android.h"

#include <algorithm>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <android-base/file.h>
#include <android-base/logging.h>
#include <android-base/strings.h>
#include <android-base/unique_fd.h>

using android::base::EndsWith;
using android::base::StartsWith;
using android::base::unique_fd;
using std::optional;
using std::span;
using std::strerror;
using std::string;
using std::vector;

namespace android {
namespace bpf {

static unsigned int page_size = static_cast<unsigned int>(getpagesize());

static string pathToObjName(const string& path) {
    // extract everything after the final slash, ie. this is the filename 'foo.o'
    string filename = android::base::Split(path, "/").back();
    // strip off everything from the final period onwards (strip '.o' suffix), ie. 'foo'
    return filename.substr(0, filename.find_last_of('.'));
}

struct codeSection {
    enum bpf_prog_type type;
    string name;
    vector<char> data;
    span<const Elf64_Rel> rel_data;
    optional<struct bpf_prog_def> prog_def;

    unique_fd prog_fd;  // fd after loading
};


static bool readCodeSections(const ElfObject& elfObj, vector<codeSection>& cs) {
    size_t entries = elfObj.SHsize();

    span<const struct bpf_prog_def> pd;
    if (!elfObj.readSectionByName("progs", pd)) return false;
    vector<const char*> progDefNames;
    if (!pd.empty() && !elfObj.getSectionSymNames("progs", progDefNames)) return false;

    for (size_t i = 0; i < entries; i++) {
        const char* const name = elfObj.getStr(elfObj.SH(i).sh_name);
        if (!name) return false;

        if (!StartsWith(name, "skfilter/")) continue;

        string oldName = name;
        string sanitizedName = name;

        // convert all slashes to underscores
        std::replace(sanitizedName.begin(), sanitizedName.end(), '/', '_');

        codeSection cs_temp = {
            .type = BPF_PROG_TYPE_SOCKET_FILTER,
            .name = sanitizedName,
        };

        auto s = elfObj.getSectionByIdx(i);
        if (s.empty() && elfObj.SH(i).sh_size > 0) return false;
        cs_temp.data.assign(s.begin(), s.end());

        vector<const char*> csSymNames;
        if (!elfObj.getSectionSymNames(oldName.c_str(), csSymNames, STT_FUNC) || csSymNames.empty())
            return false;

        string progDefExpectedName = string(csSymNames[0]) + "_def";
        for (size_t j = 0; j < progDefNames.size(); ++j) {
            if (progDefExpectedName == progDefNames[j]) {
                cs_temp.prog_def = pd[j];
                break;
            }
        }

        // Check for rel section
        if (cs_temp.data.size() > 0 && i + 1 < entries) {
            const char* next_name = elfObj.getStr(elfObj.SH(i + 1).sh_name);
            if (!next_name) return false;

            if (next_name == (".rel" + oldName)) {
                cs_temp.rel_data = elfObj.getSectionByIdx<Elf64_Rel>(i + 1);
                if (cs_temp.rel_data.empty() && elfObj.SH(i + 1).sh_size > 0) return false;
            }
        }

        if (cs_temp.data.size() > 0) cs.push_back(std::move(cs_temp));
    }
    return true;
}

static bool createMaps(const char* elfPath, const ElfObject& elfObj, vector<unique_fd>& mapFds,
                       vector<string>& mapNames) {
    span<const struct bpf_map_def> md;
    string objName = pathToObjName(string(elfPath));

    if (!elfObj.readSectionByName("maps", md)) return false;
    if (md.empty()) return true;  // no maps to read

    vector<const char*> rawMapNames;
    if (!elfObj.getSectionSymNames("maps", rawMapNames)) return false;
    for (const char* n : rawMapNames) mapNames.push_back(n);

    for (size_t i = 0; i < mapNames.size(); i++) {
        if (md[i].zero != 0) abort();

        if (kernelVer < md[i].min_kver) {
            ALOGD("skipping map %s which requires kernel version 0x%x >= 0x%x",
                  mapNames[i].c_str(), kernelVer, md[i].min_kver);
            mapFds.push_back(unique_fd());
            continue;
        }

        if (kernelVer >= md[i].max_kver) {
            ALOGD("skipping map %s which requires kernel version 0x%x < 0x%x",
                  mapNames[i].c_str(), kernelVer, md[i].max_kver);
            mapFds.push_back(unique_fd());
            continue;
        }

        // The .h file enforces that this is a power of two, and page size will
        // also always be a power of two, so this logic is actually enough to
        // force it to be a multiple of the page size, as required by the kernel.
        unsigned int max_entries = md[i].max_entries;
        if (md[i].type == BPF_MAP_TYPE_RINGBUF) {
            if (max_entries < page_size) max_entries = page_size;
        }

        // Format of pin location is /sys/fs/bpf/<prefix>map_<objName>_<mapName>
        // except that maps shared across .o's have empty <objName>
        // Note: <objName> refers to the extension-less basename of the .o file (without @ suffix).
        string mapPinLoc = string("/sys/fs/bpf/vendor/map_") +
                           (md[i].shared ? "" : objName) + "_" + mapNames[i];
        bool reuse = false;
        unique_fd fd;

        if (access(mapPinLoc.c_str(), F_OK) == 0) {
            fd.reset(mapRetrieveRO(mapPinLoc.c_str()));
            reuse = true;
        } else {
            union bpf_attr req = {
              .map_type = md[i].type,
              .key_size = md[i].key_size,
              .value_size = md[i].value_size,
              .max_entries = max_entries,
              .map_flags = md[i].map_flags,
            };
            strlcpy(req.map_name, mapNames[i].c_str(), sizeof(req.map_name));
            fd.reset(bpf(BPF_MAP_CREATE, req));
        }

        if (!fd.ok()) return false;

        if (!reuse) {
            if (bpfFdPin(fd, mapPinLoc.c_str())) {
                ALOGE("pin %s -> [%d]", mapPinLoc.c_str(), errno);
                return false;
            }
            if (chmod(mapPinLoc.c_str(), md[i].mode)) {
                ALOGE("chmod(%s, 0%o) -> [%d]", mapPinLoc.c_str(), md[i].mode, errno);
                return false;
            }
            if (chown(mapPinLoc.c_str(), (uid_t)md[i].uid, (gid_t)md[i].gid)) {
                ALOGE("chown(%s, %u, %u) -> [%d]", mapPinLoc.c_str(), md[i].uid, md[i].gid, errno);
                return false;
            }
        }

        mapFds.push_back(std::move(fd));
    }

    return true;
}

static void applyRelo(void* insnsPtr, Elf64_Addr offset, int fd) {
    int insnIndex;
    struct bpf_insn *insn, *insns;

    insns = (struct bpf_insn*)(insnsPtr);

    insnIndex = offset / sizeof(struct bpf_insn);
    insn = &insns[insnIndex];

    if (insn->code != (BPF_LD | BPF_IMM | BPF_DW)) {
        ALOGE("invalid relo for insn %d: code 0x%x", insnIndex, insn->code);
        return;
    }

    insn->imm = fd;
    insn->src_reg = BPF_PSEUDO_MAP_FD;
}

static void applyMapRelo(const ElfObject& elfObj, span<const string> mapNames,
                         vector<unique_fd>& mapFds, vector<codeSection>& cs) {
    for (size_t k = 0; k < cs.size(); k++) {
        for (const auto& rel : cs[k].rel_data) {
            int symIndex = ELF64_R_SYM(rel.r_info);

            const char* symName = elfObj.getSymNameByIdx(symIndex);
            if (!symName) return;

            // Find the map fd and apply relo
            for (size_t j = 0; j < mapNames.size(); j++) {
                if (mapNames[j] == symName) {
                    applyRelo(cs[k].data.data(), rel.r_offset, mapFds[j]);
                    break;
                }
            }
        }
    }
}

static bool loadCodeSections(const char* elfPath, vector<codeSection>& cs, const string& license) {
    string objName = pathToObjName(string(elfPath));

    for (size_t i = 0; i < cs.size(); i++) {
        unique_fd& fd = cs[i].prog_fd;
        string name = cs[i].name;

        if (!cs[i].prog_def.has_value()) {
            ALOGE("[%zu] '%s' missing program definition! bad bpf.o build?", i, name.c_str());
            return false;
        }

        unsigned min_kver = cs[i].prog_def->min_kver;
        unsigned max_kver = cs[i].prog_def->max_kver;
        if (kernelVer < min_kver || kernelVer >= max_kver) {
            ALOGD("skipping program cs[%zu].name:%s min_kver:%x max_kver:%x (kver:%x)",
                  i, name.c_str(), min_kver, max_kver, kernelVer);
            continue;
        }

        // strip any potential $foo suffix
        // this can be used to provide duplicate programs
        // conditionally loaded based on running kernel version
        name = name.substr(0, name.find_last_of('$'));

        bool reuse = false;
        // Format of pin location is
        // /sys/fs/bpf/<prefix>prog_<objName>_<progName>
        string progPinLoc = string("/sys/fs/bpf/vendor/prog_") + objName + '_' + name;
        if (access(progPinLoc.c_str(), F_OK) == 0) {
            fd.reset(retrieveProgram(progPinLoc.c_str()));
            reuse = true;
        } else {
            vector<char> log_buf(0xfffff, 0);

            union bpf_attr req = {
              .prog_type = cs[i].type,
              .kern_version = kernelVer,
              .license = ptr_to_u64(license.c_str()),
              .insns = ptr_to_u64(cs[i].data.data()),
              .insn_cnt = static_cast<__u32>(cs[i].data.size() / sizeof(struct bpf_insn)),
              .log_level = 1,
              .log_buf = ptr_to_u64(log_buf.data()),
              .log_size = static_cast<__u32>(log_buf.size()),
            };
            strlcpy(req.prog_name, cs[i].name.c_str(), sizeof(req.prog_name));
            fd.reset(bpf(BPF_PROG_LOAD, req));

            if (!fd.ok()) {
                ALOGW("BPF_PROG_LOAD call for %s (%s) returned fd: %d (%s)", elfPath,
                      cs[i].name.c_str(), fd.get(), std::strerror(errno));

                vector<string> lines = android::base::Split(log_buf.data(), "\n");

                ALOGW("BPF_PROG_LOAD - BEGIN log_buf contents:");
                for (const auto& line : lines) ALOGW("%s", line.c_str());
                ALOGW("BPF_PROG_LOAD - END log_buf contents.");

                if (cs[i].prog_def->optional) {
                    ALOGW("failed program is marked optional - continuing...");
                    continue;
                }
                ALOGE("non-optional program failed to load.");
            }
        }

        if (!fd.ok()) return false;

        if (!reuse) {
            if (bpfFdPin(fd, progPinLoc.c_str())) {
                ALOGE("create %s -> [%d]", progPinLoc.c_str(), errno);
                return false;
            }
            if (chmod(progPinLoc.c_str(), 0440)) {
                ALOGE("chmod %s 0440 -> [%d]", progPinLoc.c_str(), errno);
                return false;
            }
            if (chown(progPinLoc.c_str(), (uid_t)cs[i].prog_def->uid,
                      (gid_t)cs[i].prog_def->gid)) {
                ALOGE("chown %s %d %d -> [%d]", progPinLoc.c_str(), cs[i].prog_def->uid,
                      cs[i].prog_def->gid, errno);
                return false;
            }
        }
    }

    return true;
}

static bool loadProg(const char* elfPath, bool& isCritical) {
    ElfObject elfObj(elfPath, /* sameDevice= */ false);
    span<const char> license;
    span<const char> critical;
    vector<codeSection> cs;
    vector<unique_fd> mapFds;
    vector<string> mapNames;

    isCritical = elfObj.readSectionByName("critical", critical) && !critical.empty();

    string criticalStr = isCritical ?
            string(critical.data(), strnlen(critical.data(), critical.size())) : "";

    if (!elfObj.readSectionByName("license", license) || license.empty()) {
        ALOGE("Couldn't find license in %s", elfPath);
        return false;
    }

    string licenseStr(license.data(), strnlen(license.data(), license.size()));

    ALOGI("Platform BpfLoader loading %s%s ELF object %s with license %s",
          isCritical ? "critical for " : "optional", criticalStr.c_str(),
          elfPath, licenseStr.c_str());

    if (!readCodeSections(elfObj, cs)) {
        ALOGE("Couldn't read all code sections in %s", elfPath);
        return false;
    }

    if (!createMaps(elfPath, elfObj, mapFds, mapNames)) {
        ALOGE("Failed to create maps for %s", elfPath);
        return false;
    }

    applyMapRelo(elfObj, mapNames, mapFds, cs);

    if (!loadCodeSections(elfPath, cs, licenseStr)) {
        ALOGE("Failed to load programs");
        return false;
    }

    return true;
}

static bool loadAllElfObjects() {
    bool success = true;
    DIR* dir;
    struct dirent* ent;

    if ((dir = opendir("/vendor/etc/bpf/")) != NULL) {
        while ((ent = readdir(dir)) != NULL) {
            string s = ent->d_name;
            if (!EndsWith(s, ".o")) continue;

            string progPath("/vendor/etc/bpf/");
            progPath += s;

            bool critical;
            if (!loadProg(progPath.c_str(), critical)) {
                if (critical) success = false;
                ALOGE("Failed to load object: %s", progPath.c_str());
            }
        }
        closedir(dir);
    }
    return success;
}

}  // namespace bpf
}  // namespace android

// ----- extern C stuff for rust below here -----

void vendorBpfLoader() {
    // since we only ever get called from mainline NetBpfLoad
    // (see packages/modules/Connectivity/netbpfload/NetBpfLoad.cpp around line 516)
    // and there no arguments, so we can just pretend/assume this is the case.
    const char* argv[] = {"/system/bin/bpfloader", NULL};
    android::base::InitLogging(const_cast<char**>(argv), &android::base::KernelLogger);

    // Load all ELF objects, create programs and maps, and pin them
    if (!android::bpf::loadAllElfObjects()) {
        ALOGE("=== CRITICAL FAILURE LOADING BPF PROGRAMS FROM /vendor/etc/bpf ===");
        ALOGE("If this triggers reliably, you're probably missing kernel options or patches.");
        ALOGE("If this triggers randomly, you might be hitting some memory allocation "
              "problems or startup script race.");
        ALOGE("--- DO NOT EXPECT SYSTEM TO BOOT SUCCESSFULLY ---");
        sleep(20);
        exit(121);
    }

    const char* args[] = {"/apex/com.android.tethering/bin/netbpfload", "done", NULL};
    execve(args[0], (char**)args, environ);
    ALOGE("FATAL: execve(): %d[%s]", errno, strerror(errno));
    exit(122);
}

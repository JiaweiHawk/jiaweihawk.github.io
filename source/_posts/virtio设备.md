---
title: virtio设备
date: 2026-07-27 22:03:02
tags: ['qemu', '虚拟化']
categories: ['虚拟化']
---

# 前言

在 {% post_link virtio简介 %} 中，我们简单介绍了 virtio 的整体思想。这里以 `virtio-net-pci` 为例，进一步介绍 QEMU 中 virtio 设备相关的实现细节。

一般的设备往往由两部分组成：
- **前端**：呈现给 **guest** 的模拟硬件，其行为必须与 guest 预期的真实硬件行为保持一致
- **后端**：使用 **host** 资源处理来自前端的数据的对象，即 guest 中设备数据真正被处理的地方

前端与后端通过各自的命令行参数进行配置，并通过 `id` 关联在一起，如下所示：
```bash
# 前端：guest 中看到的 PCI 接口 virtio 网卡，其后端为 hostnet0
-device virtio-net-pci,netdev=hostnet0

# 后端：host 使用 tap 设备处理 guest 中 virtio 网卡的数据
-netdev tap,id=hostnet0,ifname=tap_for_l1
```

# 参数

QEMU 借助 `hxtool` 与 `qapi-gen` 等自动化代码生成框架，让开发者只需维护一份声明式文本，就能在构建期自动生成对应的 `.h`/`.c` 文件，避免手写大量解析逻辑与样板代码。上面这组参数正是经由它们进入 QEMU：`hxtool` 负责命令行选项的声明与帮助信息，`qapi-gen` 负责生成参数对应的数据结构与 visitor，最终由 visitor 把命令行参数解析为 C 结构体。这里只保留与 `-netdev tap` 参数解析相关的主线，其余生成细节从略。

## hxtool

hxtool 负责处理 `.hx` 文件，主要用于维护 QEMU 命令行选项与 HMP 命令的帮助信息：一方面把 `.hx` 转换成可供 C 代码包含的 `.def`/`.h`，另一方面把其中 `SRST`/`ERST` 之间的 rST 文本交给文档框架生成说明文档。

QEMU 在顶层 [meson.build](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/meson.build#L3271-L3289) 中为每个 `.hx` 文件注册了一个 `custom_target`，在构建期调用 [scripts/hxtool](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/scripts/hxtool) 将其转换为对应的 `.def`/`.h` 文件，其规则如下。

```meson
hxtool = find_program('scripts/hxtool')

hx_headers = [
  ['qemu-options.hx', 'qemu-options.def'],
  ['qemu-img-cmds.hx', 'qemu-img-cmds.h'],
]
if have_system
  hx_headers += [
    ['hmp-commands.hx', 'hmp-commands.h'],
    ['hmp-commands-info.hx', 'hmp-commands-info.h'],
  ]
endif
foreach d : hx_headers
  hxdep += custom_target(d[1],
                input: files(d[0]),
                output: d[1],
                capture: true,
                command: [hxtool, '-h', '@INPUT0@'])
endforeach
```

其中 [scripts/hxtool](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/scripts/hxtool) 本身只是一个二十余行的 shell 脚本，本质是一个“带开关的行过滤器”：把混排在同一份 `.hx` 中的“宏调用”与“文档”分离开。例如 [qemu-options.hx](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qemu-options.hx#L13)，其中既包含 `DEF(...)` 形式的宏调用，也包含 `SRST`/`ERST` 之间的文档内容。

```c
DEF("help", 0, QEMU_OPTION_h,
    "-h or -help     display this help and exit\n", QEMU_ARCH_ALL)
SRST
``-h``
    Display help and exit
ERST

DEF("version", 0, QEMU_OPTION_version,
    "-version        display version information and exit\n", QEMU_ARCH_ALL)
SRST
``-version``
    Display version information and exit
ERST
```

经过 `hxtool -h` 过滤后，即可生成只包含宏调用的 **qemu-options.def**。

```c
DEF("help", 0, QEMU_OPTION_h,
"-h or -help     display this help and exit\n", QEMU_ARCH_ALL)

DEF("version", 0, QEMU_OPTION_version,
"-version        display version information and exit\n", QEMU_ARCH_ALL)
```

后续代码只要 `#include` 这份文件，并为 `DEF` 宏提供不同的实现即可完成复用：例如 [qemu_options[]](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/system/vl.c#L922) 数组需要选项名称、参数标志、枚举值与架构掩码等信息，那么按如下方式定义宏即可。

```c
typedef struct QEMUOption {
    const char *name;
    int flags;
    int index;
    uint32_t arch_mask;
} QEMUOption;

static const QEMUOption qemu_options[] = {
    { "h", 0, QEMU_OPTION_h, QEMU_ARCH_ALL },

#define DEF(option, opt_arg, opt_enum, opt_help, arch_mask)     \
    { option, opt_arg, opt_enum, arch_mask },
#define DEFHEADING(text)
#define ARCHHEADING(text, arch_mask)

#include "qemu-options.def"
    { /* end of list */ }
};
```

可见，同一份声明配合不同的宏定义，即可派生出用途完全不同的代码：既省去了大量样板代码，也避免了手工维护多份列表所导致的遗漏与不一致。`-netdev`、`-device` 等命令行选项也借此被登记到对应的 `QemuOptsList` 中，成为后续参数解析的输入。

## qapi-gen

qapi-gen 则要复杂得多：它基于 `.json` 格式的 schema 文件，生成 QAPI 对外暴露的结构化接口及其配套代码，其中就包括各类参数对象。QEMU 在顶层 [meson.build](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/meson.build#L3217) 中查找 [scripts/qapi-gen.py](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/scripts/qapi-gen.py)，并在 [qapi/meson.build](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/meson.build#L118-L123) 中注册 `custom_target`，在构建期以 [qapi/qapi-schema.json](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/qapi-schema.json) 为输入生成对应的 `.h`/`.c` 文件，如下所示。

```meson
qapi_files = custom_target('shared QAPI source files',
  output: qapi_util_outputs + qapi_specific_outputs + qapi_nonmodule_outputs,
  input: [ files('qapi-schema.json') ],
  command: [ qapi_gen, '-o', 'qapi', '-b', '@INPUT0@' ],
  depend_files: [ qapi_inputs, qapi_gen_depends ])
```

其中，[scripts/qapi-gen.py](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/scripts/qapi-gen.py) 相当于一个编译器：它按照 [docs/devel/qapi-code-gen.rst](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/docs/devel/qapi-code-gen.rst) 中定义的 schema 语法解析 `.json` 文件，再由 `scripts/qapi/` 下的各个后端生成对应文件，其规则大致如下。

| schema 规则 | 编译规则 | 生成产物 | 描述 |
| :-: | :-: | :-: | :-: |
| `{'struct'/'enum'/'union'/'alternate':*}` | [scripts/qapi/types.py](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/scripts/qapi/types.py) 的 `gen*()` | `$(prefix)/qapi-types*.h/.c` | 生成对应的 C 语言数据结构 |
| `{'struct'/'enum'/'union'/'alternate':*}` | [scripts/qapi/visit.py](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/scripts/qapi/visit.py) 的 `visit*()` | `$(prefix)/qapi-visit*.h/.c` | 生成数据结构与 QObject 相互转换的 `visit_type*()` |
| `{'command':*}` | [scripts/qapi/commands.py](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/scripts/qapi/commands.py) 的 `gen*()` | `$(prefix)/qapi-commands*.h/.c` | 生成用于 QMP 命令的 `qmp_marshal*()` |
| `{'event':*}` | [scripts/qapi/events.py](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/scripts/qapi/events.py) 的 `gen*()` | `$(prefix)/qapi-events*.h/.c` | 生成用于发送 event 的 `qapi_event*()` |

下面只关注与本篇相关的三部分：`Netdev` 数据结构、visitor 机制以及 `netdev_add` 命令。

### Netdev 结构

这里以网卡后端所需的数据结构 **struct Netdev**（后文[后端](#后端)一节会详细分析）为例。QEMU 在 [qapi/net.json](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/net.json#L725-L760) 中按 schema 规则定义该数据结构，如下所示。

```json
##
# @Netdev:
#
# Captures the configuration of a network device.
#
# @id: identifier for monitor commands.
#
# @type: Specify the driver used for interpreting remaining arguments.
#
# Since: 1.2
##
{ 'union': 'Netdev',
  'base': { 'id': 'str', 'type': 'NetClientDriver' },
  'discriminator': 'type',
  'data': {
    'nic':      'NetLegacyNicOptions',
    'user':     'NetdevUserOptions',
    'tap':      'NetdevTapOptions',
    'l2tpv3':   'NetdevL2TPv3Options',
    'socket':   'NetdevSocketOptions',
    'stream':   'NetdevStreamOptions',
    'dgram':    'NetdevDgramOptions',
    'vde':      'NetdevVdeOptions',
    'bridge':   'NetdevBridgeOptions',
    'hubport':  'NetdevHubPortOptions',
    'netmap':   'NetdevNetmapOptions',
    'af-xdp':   { 'type': 'NetdevAFXDPOptions',
                  'if': 'CONFIG_AF_XDP' },
    'vhost-user': 'NetdevVhostUserOptions',
    'vhost-vdpa': 'NetdevVhostVDPAOptions',
    'vmnet-host': { 'type': 'NetdevVmnetHostOptions',
                    'if': 'CONFIG_VMNET' },
    'vmnet-shared': { 'type': 'NetdevVmnetSharedOptions',
                      'if': 'CONFIG_VMNET' },
    'vmnet-bridged': { 'type': 'NetdevVmnetBridgedOptions',
                       'if': 'CONFIG_VMNET' } } }
```

因此，在构建时 `scripts/qapi-gen.py` 会据此在 `${prefix}/qapi/qapi-types-net.h` 中生成对应的数据结构，如下所示。

```c
struct Netdev {
    char *id;
    NetClientDriver type;
    union { /* union tag is @type */
        NetLegacyNicOptions nic;
        NetdevUserOptions user;
        NetdevTapOptions tap;
        NetdevL2TPv3Options l2tpv3;
        NetdevSocketOptions socket;
        NetdevStreamOptions stream;
        NetdevDgramOptions dgram;
        NetdevVdeOptions vde;
        NetdevBridgeOptions bridge;
        NetdevHubPortOptions hubport;
        NetdevNetmapOptions netmap;
#if defined(CONFIG_AF_XDP)
        NetdevAFXDPOptions af_xdp;
#endif /* defined(CONFIG_AF_XDP) */
        NetdevVhostUserOptions vhost_user;
        NetdevVhostVDPAOptions vhost_vdpa;
#if defined(CONFIG_VMNET)
        NetdevVmnetHostOptions vmnet_host;
#endif /* defined(CONFIG_VMNET) */
#if defined(CONFIG_VMNET)
        NetdevVmnetSharedOptions vmnet_shared;
#endif /* defined(CONFIG_VMNET) */
#if defined(CONFIG_VMNET)
        NetdevVmnetBridgedOptions vmnet_bridged;
#endif /* defined(CONFIG_VMNET) */
    } u;
};
```

此后 QEMU 代码只要包含该头文件，就可以直接使用这些数据结构。

### visitor

在 QEMU 中，QMP 命令参数、命令行参数、数据结构的深拷贝与释放等场景，都需要遍历并读写一个 QAPI 数据结构。若为每种结构、每种用途各写一遍，会产生大量重复代码。

为此 QEMU 提供了 visitor 机制：由 qapi-gen 为每个数据结构生成统一的遍历入口（如 `visit_type_Netdev()`），而遍历过程中“如何读写一个字段”则由传入的 `Visitor` 中不同的回调函数决定，从而实现不同的功能。

具体地，QEMU 中所有 Visitor 都以 [struct Visitor](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/include/qapi/visitor-impl.h#L37-L135) 为统一接口，其核心是一组成员回调：`start_struct`/`check_struct`/`end_struct` 负责结构体遍历的起止与校验，`start_list`/`next_list`/`end_list` 负责列表，`type_int64`/`type_uint64`/`type_bool`/`type_str` 等负责标量字段的读写，`type_any` 则处理任意 `QObject`。

对上面生成的 **struct Netdev**，**visit_type_Netdev()** 的遍历顺序如下：

```c
bool visit_type_Netdev(Visitor *v, const char *name,
                 Netdev **obj, Error **errp)
{
    bool ok = false;

    if (!visit_start_struct(v, name, (void **)obj, sizeof(Netdev), errp)) {
        return false;
    }
    if (!*obj) {
        /* incomplete */
        assert(visit_is_dealloc(v));
        ok = true;
        goto out_obj;
    }
    if (!visit_type_Netdev_members(v, *obj, errp)) {
        goto out_obj;
    }
    ok = visit_check_struct(v, errp);
out_obj:
    visit_end_struct(v, (void **)obj);
    if (!ok && visit_is_input(v)) {
        qapi_free_Netdev(*obj);
        *obj = NULL;
    }
    return ok;
}
```

可以看到：首先在 [**visit_start_struct()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/qapi-visit-core.c#L44) 中调用 **start_struct** 回调，完成本次访问的初始化；接着由 qapi-gen 生成的 **visit_type_Netdev_members()** 调用 **type_X** 等回调，处理结构体中的各个字段；然后在 [**visit_check_struct()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/qapi-visit-core.c#L61) 中调用 **check_struct** 回调做合法性校验；最后在 [**visit_end_struct()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/qapi-visit-core.c#L67) 中调用 **end_struct** 回调完成清理。

QEMU 中共有 8 种 Visitor 实现，如下所示。

| 数据结构 | 文件 | 描述 |
| :-: | :-: | :-: |
| [`struct QObjectInputVisitor`](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/qobject-input-visitor.c#L45-L57) | `qapi/qobject-input-visitor.c` | 把一个 QObject（QDict/QList）解析成 QAPI 数据结构 |
| [`struct QObjectOutputVisitor`](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/qobject-output-visitor.c#L33-L39) | `qapi/qobject-output-visitor.c` | 把一个 QAPI 数据结构序列化成 QObject 树 |
| [`struct StringInputVisitor`](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/string-input-visitor.c#L43-L56) | `qapi/string-input-visitor.c` | 把单个字符串解析成标量或扁平整型列表 |
| [`struct StringOutputVisitor`](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/string-output-visitor.c#L55-L69) | `qapi/string-output-visitor.c` | 把标量或整型列表反向格式化成一行可读字符串 |
| [`struct OptsVisitor`](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/opts-visitor.c#L65-L99) | `qapi/opts-visitor.c` | 把扁平的 `QemuOpts` 解析成 QAPI 结构体 |
| [`struct QapiDeallocVisitor`](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/qapi-dealloc-visitor.c#L20-L23) | `qapi/qapi-dealloc-visitor.c` | 以后序遍历递归释放一个 QAPI 对象及其所有成员 |
| [`struct QapiCloneVisitor`](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/qapi-clone-visitor.c#L17-L20) | `qapi/qapi-clone-visitor.c` | 对 QAPI 对象做深拷贝 |
| [`struct ForwardFieldVisitor`](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/qapi-forward-visitor.c#L27-L35) | `qapi/qapi-forward-visitor.c` | 把顶层字段名翻译成另一个名字后再转发 |

这里以解析命令行参数 `-netdev tap,id=hostnet0,ifname=tap_for_l1` 为例，介绍 `OptsVisitor` 如何把 `QemuOpts` 解析成 **struct Netdev**。整个过程的入口是 [**net_client_init()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/net.c#L1384)：它先用 [**opts_visitor_new()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/opts-visitor.c#L553) 创建一个装好各回调的 `Visitor`，再调用 `visit_type_Netdev()` 完成解析，如下所示。

```c
static int net_client_init(QemuOpts *opts, bool is_netdev, Error **errp)
{
    Netdev *object = NULL;
    int ret = -1;
    Visitor *v = opts_visitor_new(opts);
    ...
    if (visit_type_Netdev(v, NULL, &object, errp)) {
        ret = net_client_init1(object, is_netdev, errp);
    }

    qapi_free_Netdev(object);
    ...
    visit_free(v);
    return ret;
}
```

**opts_visitor_new()** 所创建的 **OptsVisitor** 核心思路是：先把 `QemuOpts` 中每一个元素 `(key, val)` 收录到哈希表 [`unprocessed_opts`](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/opts-visitor.c#L77) 中，其键为元素的 `key`，值为同名 `key` 的所有 `val` 按出现顺序组成的 **GQueue**；解析某个字段时，再按字段名从表中取出对应的队列，取队尾元素（即同名参数最后一次出现的值生效）解析并赋值。

因此，**OptsVisitor** 会在第一个 **start_struct** 回调，即 [**opts_start_struct()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/opts-visitor.c#L137) 中构建这张哈希表：

```c
static bool
opts_start_struct(Visitor *v, const char *name, void **obj,
                  size_t size, Error **errp)
{
    OptsVisitor *ov = to_ov(v);
    const QemuOpt *opt;

    if (obj) {
        *obj = g_malloc0(size);
    }
    if (ov->depth++ > 0) {
        return true;
    }

    ov->unprocessed_opts = g_hash_table_new_full(&g_str_hash, &g_str_equal,
                                                 NULL, &destroy_list);
    QTAILQ_FOREACH(opt, &ov->opts_root->head, next) {
        /* ensured by qemu-option.c::opts_do_parse() */
        assert(strcmp(opt->name, "id") != 0);

        opts_visitor_insert(ov->unprocessed_opts, opt);
    }

    if (ov->opts_root->id != NULL) {
        ov->fake_id_opt = g_malloc0(sizeof *ov->fake_id_opt);

        ov->fake_id_opt->name = g_strdup("id");
        ov->fake_id_opt->str = g_strdup(ov->opts_root->id);
        opts_visitor_insert(ov->unprocessed_opts, ov->fake_id_opt);
    }
    return true;
}
```

因此上面的 `-netdev tap,id=hostnet0,ifname=tap_for_l1` 会被整理成如下结构。

| 键 | 对应的 GQueue（按出现顺序入队，取值时取队尾） |
| :-: | :-: |
| type | ["tap"] |
| id | ["hostnet0"] |
| ifname | ["tap_for_l1"] |

随后在 **visit_type_Netdev_members()** 中会依次解析 **struct Netdev** 的各个字段，并把已解析的键从哈希表 **unprocessed_opts** 中移除。以 `type` 字段为例：由 **visit_type_NetClientDriver()** → [**visit_type_enum()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/qapi-visit-core.c#L424) → **input_type_enum()** 最终调用 **visit_type_str()**，落到回调函数 [**opts_type_str()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/opts-visitor.c#L350)：

```c
static bool
opts_type_str(Visitor *v, const char *name, char **obj, Error **errp)
{
    OptsVisitor *ov = to_ov(v);
    const QemuOpt *opt;

    opt = lookup_scalar(ov, name, errp);
    if (!opt) {
        *obj = NULL;
        return false;
    }
    *obj = g_strdup(opt->str ? opt->str : "");
    ...
    processed(ov, name);
    return true;
}
```

它先调用 [**lookup_scalar()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/opts-visitor.c#L318) 从 **unprocessed_opts** 中取出 `type` 对应的元素，把其字符串值赋给目标字段，再调用 [**processed()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/opts-visitor.c#L338) 把该键从 **unprocessed_opts** 中删除，既避免重复解析，也为最后的校验留下依据。其余字段的解析方式完全相同，区别仅在于调用的 **type_X** 回调不同（整型走 [**opts_type_int64()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/opts-visitor.c#L395)、布尔走 [**opts_type_bool()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/opts-visitor.c#L372) 等）。

在解析完 **struct Netdev** 的所有字段后，接着会在 **visit_check_struct()** 中，即 [**opts_check_struct()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/opts-visitor.c#L171) 检查哈希表里是否还有未被解析的键值对。若还有剩余，说明命令行传入了无法识别的参数，此时报错即可。

```c
static bool
opts_check_struct(Visitor *v, Error **errp)
{
    OptsVisitor *ov = to_ov(v);
    GHashTableIter iter;
    GQueue *any;

    if (ov->depth > 1) {
        return true;
    }

    /* we should have processed all (distinct) QemuOpt instances */
    g_hash_table_iter_init(&iter, ov->unprocessed_opts);
    if (g_hash_table_iter_next(&iter, NULL, (void **)&any)) {
        const QemuOpt *first;

        first = g_queue_peek_head(any);
        error_setg(errp, QERR_INVALID_PARAMETER, first->name);
        return false;
    }
    return true;
}
```

最后，在 **visit_end_struct()** 中，即 [**opts_end_struct()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/opts-visitor.c#L195) 释放初始化阶段分配的资源即可。至此，`-netdev tap,...` 这条命令行变成了内存中的 **struct Netdev**，随后由 [**net_client_init1()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/net.c#L1279) 按 `type` 分发到 [**net_init_tap()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/tap.c#L812) 完成 tap 后端的初始化，详见[初始化后端](#初始化后端)一节。

### qmp

除数据结构之外，qapi 的 `*.json` 中还会用 `{'command':*}` 规则定义 QMP 命令。这里仍以网卡后端为例：QEMU 在 [qapi/net.json](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/net.json#L56) 中定义了 `netdev_add` 命令，其参数正是上一节的 **struct Netdev**，如下所示。

```json
##
# @netdev_add:
#
# Add a network backend.
#
# Additional arguments depend on the type.
#
# Since: 0.14
#
# Errors:
#     - If @type is not a valid network backend, DeviceNotFound
#
# Example:
#
#     -> { "execute": "netdev_add",
#          "arguments": { "type": "user", "id": "netdev1",
#                         "dnssearch": [ { "str": "example.org" } ] } }
#     <- { "return": {} }
##
{ 'command': 'netdev_add', 'data': 'Netdev', 'boxed': true,
  'allow-preconfig': true }
```

其中 `'data': 'Netdev'` 指定了该命令的参数类型；`'boxed': true` 表示生成的 C 函数直接接收一个装箱后的 **struct Netdev** 指针，而不是展开后的各个字段。

在构建时 `scripts/qapi/commands.py` 会据此在 `${prefix}/qapi/qapi-commands-net.c` 中生成对应的 QMP 处理框架函数 **qmp_marshal_netdev_add()**，如下所示。

```c
void qmp_marshal_netdev_add(QDict *args, QObject **ret, Error **errp)
{
    ...
    Netdev arg = {0};

    v = qobject_input_visitor_new_qmp(QOBJECT(args));
    if (!visit_start_struct(v, NULL, NULL, 0, errp)) {
        goto out;
    }
    if (visit_type_Netdev_members(v, &arg, errp)) {
        ok = visit_check_struct(v, errp);
    }
    visit_end_struct(v, NULL);
    if (!ok) {
        goto out;
    }
    ...
    qmp_netdev_add(&arg, &err);
    if (err) {
        ...
        error_propagate(errp, err);
        goto out;
    }
    ...
}
```

可以看到，它同样借助 visitor 机制完成工作：先创建 input visitor，把 QMP 请求中的 **QDict** 反序列化为 **struct Netdev**；解析成功后调用真正的处理函数 [**qmp_netdev_add()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/net.c#L1444)。因此在 QEMU 中新增一条 QMP 命令时，只需要在 schema 中声明命令、再实现对应的 `qmp_*()` 函数即可，参数解析等框架代码全都由 qapi-gen 自动生成。

不过 marshal 函数本身并不会被自动调用，它需要先注册进 QMP 的命令表。为此 `scripts/qapi/commands.py` 会在 `${prefix}/qapi/qapi-init-commands.c` 中生成 `qmp_init_marshal()`，由它调用 [**qmp_register_command()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/qmp-registry.c#L18) 把各命令连同其选项注册到全局链表 `qmp_commands` 中，如下所示。

```c
void qmp_init_marshal(QmpCommandList *cmds)
{
    QTAILQ_INIT(cmds);

    qmp_register_command(cmds, "netdev_add",
                         qmp_marshal_netdev_add, QCO_ALLOW_PRECONFIG, 0);
    ...
}
```

此后 QMP 客户端发来的请求会由 [**monitor_qmp_dispatch()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/monitor/qmp.c#L163) 交给 [**qmp_dispatch()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/qmp-dispatch.c#L137)：它先用 [**qmp_find_command()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/qmp-registry.c#L35) 按命令名查表，再调用查到的 `cmd->fn()`，也就是前面生成的 marshal 函数。

```c
// qapi/qmp-dispatch.c
cmd = qmp_find_command(cmds, command);
if (cmd == NULL) {
    error_set(&err, ERROR_CLASS_COMMAND_NOT_FOUND,
              "The command %s has not been found", command);
    goto out;
}
...
monitor_set_cur(qemu_coroutine_self(), cur_mon);
cmd->fn(args, &ret, &err);
monitor_set_cur(qemu_coroutine_self(), NULL);
```

至此，参数解析的两条入口已经清晰：命令行经 [**net_client_init()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/net.c#L1384) → **OptsVisitor** 解析，QMP 经 `qmp_dispatch()` 查表 → `qmp_marshal_netdev_add()` 反序列化 → [**qmp_netdev_add()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/net.c#L1444)，最终都汇聚到 [**net_client_init1()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/net.c#L1279)。此外，`{'event':*}` 定义的事件由 `scripts/qapi/events.py` 生成 `qapi_event_send_*()` 发送函数，其数据流向与命令相反：先用 **QObjectOutputVisitor** 序列化参数，再由 [**qmp_event_build_dict()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qapi/qmp-event.c#L36) 组装 **QDict**，最后通过 [**qapi_event_emit()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/monitor/monitor.c#L415) 上报。

# 数据结构

`-device virtio-net-pci,netdev=hostnet0 -netdev tap,id=hostnet0,ifname=tap_for_l1` 在 QEMU 内部对应三组数据结构：

- **前端设备**：[**struct VirtIONetPCI**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-net-pci.c#L36) 是 PCI 外壳，[**struct VirtIONet**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/include/hw/virtio/virtio-net.h#L166) 承载 virtio 网卡语义
- **后端设备**：[**struct TAPState**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/tap.c#L50) 把 host 上的 tap 文件描述符包装成一个网卡后端
- **公共抽象**：[**struct NetClientState**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/include/net/net.h#L103) 描述一个网络节点，[**struct NetClientInfo**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/include/net/net.h#L73) 是该节点的行为函数表

前后端之间并不存在直接的成员指针：两者都只认识 `NetClientState`，先通过 `nc->peer` 找到对端节点，再通过 `nc->info` 调用对端的行为回调。这是理解后文所有代码的前提。

## 公共抽象

### struct NetClientState

前端有 `VirtIONet`，后端有 `TAPState`，两者的类型完全不同、也不能直接互操作。QEMU 的做法是把每一个参与数据收发的节点抽象为 [**struct NetClientState**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/include/net/net.h#L103)，前端与后端各持有一个并互为 peer：

```c
struct NetClientState {
    NetClientInfo *info;
    int link_down;
    QTAILQ_ENTRY(NetClientState) next;
    NetClientState *peer;
    NetQueue *incoming_queue;
    char *model;
    char *name;
    char info_str[256];
    unsigned receive_disabled : 1;
    NetClientDestructor *destructor;
    unsigned int queue_index;
    unsigned rxfilter_notify_enabled:1;
    int vring_enable;
    int vnet_hdr_len;
    bool is_netdev;
    bool do_not_pad; /* do not pad to the minimum ethernet frame length */
    bool is_datapath;
    QTAILQ_HEAD(, NetFilterState) filters;
};
```

其中几个关键字段：

- `info`：指向 `NetClientInfo` 行为表，决定这个节点“是什么”（NIC/TAP 等）以及“能做什么”
- `peer`：指向配对的对端节点，是前后端关联的唯一桥梁
- `incoming_queue`：本节点的接收暂存队列：发送方优先把数据同步投递给对端 `NetClientInfo` 的收包回调，对端暂时收不下时才暂存到队列中，待其就绪后再重新投递
- `next`：链表指针，所有 `NetClientState` 都通过它挂入全局的 [**net_clients**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/net.c#L66) 队列，后续前端正是借助这一链表按 `id` 查找其后端

### struct NetClientInfo

[**struct NetClientInfo**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/include/net/net.h#L73) 是一张行为函数表（本质是函数指针集合，作用与 C++ 的虚表类似），描述该节点的能力：

```c
typedef struct NetClientInfo {
    NetClientDriver type;
    size_t size;
    NetReceive *receive;
    NetReceive *receive_raw;
    NetReceiveIOV *receive_iov;
    NetCanReceive *can_receive;
    NetStart *start;
    NetLoad *load;
    NetStop *stop;
    NetCleanup *cleanup;
    LinkStatusChanged *link_status_changed;
    QueryRxFilter *query_rx_filter;
    NetPoll *poll;
    HasUfo *has_ufo;
    HasUso *has_uso;
    HasVnetHdr *has_vnet_hdr;
    HasVnetHdrLen *has_vnet_hdr_len;
    GetUsingVnetHdr *get_using_vnet_hdr;
    UsingVnetHdr *using_vnet_hdr;
    SetOffload *set_offload;
    GetVnetHdrLen *get_vnet_hdr_len;
    SetVnetHdrLen *set_vnet_hdr_len;
    SetVnetLE *set_vnet_le;
    SetVnetBE *set_vnet_be;
    NetAnnounce *announce;
    SetSteeringEBPF *set_steering_ebpf;
    NetCheckPeerType *check_peer_type;
} NetClientInfo;
```

其中最重要的是收包方向的两个回调 **receive**/**receive_iov**，前后端正是靠它们完成数据面的互通：guest 发包时，前端节点通过 `nc->peer` 找到后端节点，调用后端 `info->receive_iov`，把报文交给后端处理；反过来，host 侧有报文到达时，后端节点同样通过 `peer` 调用前端 `info->receive`，把报文送进 guest。

### struct NetQueue

[**struct NetQueue**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/queue.c#L52) 是节点的接收暂存队列，如下所示：

```c
struct NetQueue {
    void *opaque;
    uint32_t nq_maxlen;
    uint32_t nq_count;
    NetQueueDeliverFunc *deliver;

    QTAILQ_HEAD(, NetPacket) packets;

    unsigned delivering : 1;
};
```

其中 `packets` 为暂存数据的链表；而 `deliver` 为投递的回调函数，由它最终调用本节点 `NetClientInfo` 的 **receive**/**receive_iov** 完成接收。需要注意的是，**packets 链表并非收包的必经之路，而是兜底路径**。

对于 `-device virtio-net-pci,netdev=hostnet0 -netdev tap,id=hostnet0,ifname=tap_for_l1` 的前后端，其 `NetClientState` 都会经由 [**qemu_new_net_queue()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/queue.c#L63) 创建各自的 `NetQueue`，其调用链分别如下：

```text
// 前端
virtio_net_device_realize
→ qemu_new_nic
→ qemu_net_client_setup
→ qemu_new_net_queue

// 后端
net_init_tap
→ net_init_tap_one
→ net_tap_fd_init
→ qemu_new_net_client
→ qemu_net_client_setup
→ qemu_new_net_queue
```

可以看到，前后端注册的 `deliver` 回调都是 [**qemu_deliver_packet_iov()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/net.c#L817)：在投递时，它会根据接收节点 `NetClientInfo` 中实现了哪个回调，选择调用 `receive_iov` 或 `receive` 完成真正的接收，进而把报文交到 guest 或 host。前端与后端各自的收包路径将在下文分别展开。

## 前端

### struct VirtIONetPCI

virtio 前端通常由“PCI 外壳 + virtio 设备”两层拼成，`virtio-net-pci` 也不例外。它的类型信息由 [**virtio_net_pci_info**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-net-pci.c#L93) 描述：

```c
static const VirtioPCIDeviceTypeInfo virtio_net_pci_info = {
    .base_name             = TYPE_VIRTIO_NET_PCI,
    .generic_name          = "virtio-net-pci",
    .transitional_name     = "virtio-net-pci-transitional",
    .non_transitional_name = "virtio-net-pci-non-transitional",
    .instance_size = sizeof(VirtIONetPCI),
    .instance_init = virtio_net_pci_instance_init,
    .class_init    = virtio_net_pci_class_init,
};

struct VirtIONetPCI {
    VirtIOPCIProxy parent_obj;
    VirtIONet vdev;
};
```

其两个成员分工非常清晰：

- **parent_obj（struct VirtIOPCIProxy）**：virtio 传输层（transport）的 PCI 实现，把 virtio 的通用配置、通知等寄存器映射成 PCI 的 BAR，guest 中的 virtio-net-pci 驱动正是通过这些 BAR 与设备交互
- **vdev（struct VirtIONet）**：真正的 virtio 网卡设备，管理收发 vq、MAC、多队列等设备语义，数据面的收发包最终由它交给网卡后端

### struct VirtIOPCIProxy

[**struct VirtIOPCIProxy**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/include/hw/virtio/virtio-pci.h#L134) 结构如下所示：

```c
struct VirtIOPCIProxy {
    PCIDevice pci_dev;
    MemoryRegion bar;
    union {
        struct {
            VirtIOPCIRegion common;
            VirtIOPCIRegion isr;
            VirtIOPCIRegion device;
            VirtIOPCIRegion notify;
            VirtIOPCIRegion notify_pio;
        };
        VirtIOPCIRegion regs[5];
    };
    VirtIOPCIRegion lm;
    MemoryRegion modern_bar;
    MemoryRegion io_bar;
    uint32_t legacy_io_bar_idx;
    uint32_t msix_bar_idx;
    uint32_t modern_io_bar_idx;
    uint32_t modern_mem_bar_idx;
    int config_cap;
    uint32_t flags;
    bool disable_modern;
    bool ignore_backend_features;
    OnOffAuto disable_legacy;
    /* Transitional device id */
    uint16_t trans_devid;
    uint32_t class_code;
    uint32_t nvectors;
    uint32_t dfselect;
    uint32_t gfselect;
    uint32_t guest_features[2];
    VirtIOPCIQueue vqs[VIRTIO_QUEUE_MAX];

    VirtIOIRQFD *vector_irqfd;
    int nvqs_with_notifiers;
    VirtioBusState bus;
};
```

它本质上是 virtio 传输层在 PCI 总线上的实现，几个关键字段：

- `pci_dev`：内嵌的 **PCIDevice**，QOM 对象树的父对象，设备以它为主体挂到 guest 的 PCI 总线上
- `modern_bar`/`io_bar`：作为 BAR 暴露给 guest 的 **MemoryRegion**，virtio modern 规范的 common、isr、device、notify 等寄存器组（即 `regs[]` 中的各 region）就映射在这里
- `vqs[]`：每个 virtqueue 在 PCI 传输层的状态，例如 guest 侧 avail/used 环的地址与通知方式
- `nvectors`/`vector_irqfd`：MSI-X 中断向量与 virtqueue 之间的映射
- `bus`：内嵌的 **VirtioBusState**。[**virtio_net_pci_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-net-pci.c#L49) 正是通过 `qdev_realize(vdev, BUS(&vpci_dev->bus), ...)` 把内嵌的 `VirtIONet` 挂上这条总线，“PCI 外壳 + virtio 设备”就此组合完成。

### struct VirtIONet

而 [**struct VirtIONet**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/include/hw/virtio/virtio-net.h#L166) 结构如下所示：

```c
struct VirtIONet {
    VirtIODevice parent_obj;
    uint8_t mac[ETH_ALEN];
    uint16_t status;
    VirtIONetQueue *vqs;
    VirtQueue *ctrl_vq;
    NICState *nic;
    /* RSC Chains - temporary storage of coalesced data,
       all these data are lost in case of migration */
    QTAILQ_HEAD(, VirtioNetRscChain) rsc_chains;
    uint32_t tx_timeout;
    int32_t tx_burst;
    uint32_t has_vnet_hdr;
    size_t host_hdr_len;
    size_t guest_hdr_len;
    uint64_t host_features;
    uint32_t rsc_timeout;
    uint8_t rsc4_enabled;
    uint8_t rsc6_enabled;
    uint8_t has_ufo;
    uint32_t mergeable_rx_bufs;
    uint8_t promisc;
    uint8_t allmulti;
    uint8_t alluni;
    uint8_t nomulti;
    uint8_t nouni;
    uint8_t nobcast;
    uint8_t vhost_started;
    struct {
        uint32_t in_use;
        uint32_t first_multi;
        uint8_t multi_overflow;
        uint8_t uni_overflow;
        uint8_t *macs;
    } mac_table;
    uint32_t *vlans;
    virtio_net_conf net_conf;
    NICConf nic_conf;
    DeviceState *qdev;
    int multiqueue;
    uint16_t max_queue_pairs;
    uint16_t curr_queue_pairs;
    uint16_t max_ncs;
    size_t config_size;
    char *netclient_name;
    char *netclient_type;
    uint64_t curr_guest_offloads;
    /* used on saved state restore phase to preserve the curr_guest_offloads */
    uint64_t saved_guest_offloads;
    AnnounceTimer announce_timer;
    bool needs_vnet_hdr_swap;
    bool mtu_bypass_backend;
    /* primary failover device is hidden*/
    bool failover_primary_hidden;
    bool failover;
    DeviceListener primary_listener;
    QDict *primary_opts;
    bool primary_opts_from_json;
    NotifierWithReturn migration_state;
    VirtioNetRssData rss_data;
    struct NetRxPkt *rx_pkt;
    struct EBPFRSSContext ebpf_rss;
    uint32_t nr_ebpf_rss_fds;
    char **ebpf_rss_fds;
};
```

注意 `VirtIONet` 持有的不是单个 `NetClientState`：多队列场景下，每个收发队列各对应一个前端节点，这些节点统一聚合在 [**struct NICState**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/include/net/net.h#L126) 中，由 `VirtIONet` 的 `nic` 成员持有：

```c
typedef struct NICState {
    NetClientState *ncs;
    NICConf *conf;
    MemReentrancyGuard *reentrancy_guard;
    void *opaque;
    bool peer_deleted;
} NICState;
```

每个队列前端节点的行为由 [**net_virtio_info**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/net/virtio-net.c#L3418) 描述：

```c
static NetClientInfo net_virtio_info = {
    .type = NET_CLIENT_DRIVER_NIC,
    .size = sizeof(NICState),
    .can_receive = virtio_net_can_receive,
    .receive = virtio_net_receive,
    .link_status_changed = virtio_net_set_link_status,
    .query_rx_filter = virtio_net_query_rxfilter,
    .announce = virtio_net_announce,
};
```

当 host 侧有报文到达 tap 设备时，后端最终通过 `peer` 调用到前端的 [**virtio_net_receive()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/net/virtio-net.c#L2691)，把报文写入 guest 预先挂到接收 vq 的缓冲中并通知 guest。其调用链如下：

```text
tap_send
→ qemu_send_packet_async
→ qemu_net_queue_send
→ qemu_net_queue_deliver
→ qemu_deliver_packet_iov
→ nc_sendv_compat
→ virtio_net_receive
```

## 后端

QEMU 用 [**struct TAPState**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/tap.c#L50) 表示 tap 后端，将 host 上的 tun/tap 字符设备包装成一个 **struct NetClientState** 节点，其定义如下。

```c
typedef struct TAPState {
    NetClientState nc;
    int fd;
    char down_script[1024];
    char down_script_arg[128];
    uint8_t buf[NET_BUFSIZE];
    bool read_poll;
    bool write_poll;
    bool using_vnet_hdr;
    bool has_ufo;
    bool has_uso;
    bool enabled;
    VHostNetState *vhost_net;
    unsigned host_vnet_hdr_len;
    Notifier exit;
} TAPState;
```

`nc` 同样是首成员，这一布局让 QEMU 在只持有 `NetClientState *` 时，可以用 `DO_UPCAST(TAPState, nc, nc)`（本质是 `container_of`）反推出整个 `TAPState`。

而后端节点的行为由 `nc->info` 指向的 [**net_tap_info**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/tap.c#L389) 提供：

```c
static NetClientInfo net_tap_info = {
    .type = NET_CLIENT_DRIVER_TAP,
    .size = sizeof(TAPState),
    .receive = tap_receive,
    .receive_raw = tap_receive_raw,
    .receive_iov = tap_receive_iov,
    .poll = tap_poll,
    .cleanup = tap_cleanup,
    .has_ufo = tap_has_ufo,
    .has_uso = tap_has_uso,
    .has_vnet_hdr = tap_has_vnet_hdr,
    .has_vnet_hdr_len = tap_has_vnet_hdr_len,
    .get_using_vnet_hdr = tap_get_using_vnet_hdr,
    .using_vnet_hdr = tap_using_vnet_hdr,
    .set_offload = tap_set_offload,
    .get_vnet_hdr_len = tap_get_vnet_hdr_len,
    .set_vnet_hdr_len = tap_set_vnet_hdr_len,
    .set_vnet_le = tap_set_vnet_le,
    .set_vnet_be = tap_set_vnet_be,
    .set_steering_ebpf = tap_set_steering_ebpf,
};
```

当 guest 向外发包时，前端最终通过 `peer` 调用到后端的 [**tap_receive_iov()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/tap.c#L116)，后者经 `tap_write_packet()` 用 `writev()` 把报文写入 tap 设备的 fd，报文由此进入 host 的网络协议栈。其调用链如下：

```text
virtio_net_tx_bh
→ virtio_net_flush_tx
→ qemu_sendv_packet_async
→ qemu_net_queue_send_iov
→ qemu_net_queue_deliver_iov
→ qemu_deliver_packet_iov
→ tap_receive_iov
```

# 启动过程

这里详细介绍一下 `-device virtio-net-pci,netdev=hostnet0 -netdev tap,id=hostnet0,ifname=tap_for_l1` 这组命令行参数对应网卡的启动过程。

## 初始化后端

由于前端依赖于后端，所以后端往往先于前端构建。QEMU 会在 [**qemu_create_late_backends()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/system/vl.c#L2005) 中初始化网卡等后端，其中调用 [**net_init_clients()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/net.c#L1848) 完成网卡后端的初始化，如下所示：

```c
//#0  net_init_clients () at ../net/net.c:1851
//#1  0x0000555555b32fb0 in qemu_create_late_backends () at ../system/vl.c:2011
//#2  0x0000555555b37745 in qemu_init (argc=0x26, argv=0x7fffffffd968)
//    at ../system/vl.c:3712
//#3  0x0000555555d92c58 in main (argc=0x26, argv=0x7fffffffd968)
//    at ../system/main.c:47
//#4  0x00007ffff7b62ca8 in __libc_start_call_main (
//    main=main@entry=0x555555d92c38 <main>, argc=argc@entry=0x26,
//    argv=argv@entry=0x7fffffffd968)
//    at ../sysdeps/nptl/libc_start_call_main.h:58
//#5  0x00007ffff7b62d65 in __libc_start_main_impl (main=0x555555d92c38 <main>,
//    argc=0x26, argv=0x7fffffffd968, init=<optimized out>,
//    fini=<optimized out>, rtld_fini=<optimized out>, stack_end=0x7fffffffd958)
//    at ../csu/libc-start.c:360
//#6  0x000055555584b661 in _start ()
void net_init_clients(void)
{
    net_change_state_entry =
        qemu_add_vm_change_state_handler(net_vm_change_state_handler, NULL);

    QTAILQ_INIT(&net_clients);

    netdev_init_modern();

    qemu_opts_foreach(qemu_find_opts("netdev"), net_init_netdev, NULL,
                      &error_fatal);

    qemu_opts_foreach(qemu_find_opts("nic"), net_param_nic, NULL,
                      &error_fatal);

    qemu_opts_foreach(qemu_find_opts("net"), net_init_client, NULL,
                      &error_fatal);
}
```

可以看到，其会调用 [**net_init_netdev()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/net.c#L1739) 处理 **netdev** 选项组中的每个后端选项，本例即 `-netdev tap,id=hostnet0,ifname=tap_for_l1`，如下所示：

```c
static int net_init_netdev(void *dummy, QemuOpts *opts, Error **errp)
{
    const char *type = qemu_opt_get(opts, "type");

    if (type && is_help_option(type)) {
        show_netdevs();
        exit(0);
    }
    return net_client_init(opts, true, errp);
}

static int net_client_init(QemuOpts *opts, bool is_netdev, Error **errp)
{
    ...
    Visitor *v = opts_visitor_new(opts);
    ...
    if (visit_type_Netdev(v, NULL, &object, errp)) {
        ret = net_client_init1(object, is_netdev, errp);
    }

    qapi_free_Netdev(object);

out:
    g_strfreev(substrings);
    visit_free(v);
    return ret;
}
```

其核心逻辑在 [**net_client_init1()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/net.c#L1279)，会根据 netdev 的类型调用对应的初始化函数，如下所示：

```c
static int (* const net_client_init_fun[NET_CLIENT_DRIVER__MAX])(
    const Netdev *netdev,
    const char *name,
    NetClientState *peer, Error **errp) = {
        ...
        [NET_CLIENT_DRIVER_TAP]       = net_init_tap,
        ...
};

static int net_client_init1(const Netdev *netdev, bool is_netdev, Error **errp)
{
    ...
    NetClientState *nc;
    ...
    if (net_client_init_fun[netdev->type](netdev, netdev->id, peer, errp) < 0) {
        /* FIXME drop when all init functions store an Error */
        if (errp && !*errp) {
            error_setg(errp, "Device '%s' could not be initialized",
                       NetClientDriver_str(netdev->type));
        }
        return -1;
    }
    ...
}
```
在这里即调用 [**net_init_tap()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/tap.c#L812)。它会针对每个网卡队列分别调用 [**net_tap_init()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/tap.c#L663) 打开一个 tap 设备，再通过 [**net_init_tap_one()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/tap.c#L700) 将 tap 设备的文件描述符包装为 [**struct TAPState**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/tap.c#L50)，等待后续前端进行关联。

```c
int net_init_tap(const Netdev *netdev, const char *name,
                 NetClientState *peer, Error **errp)
{
    ...
    tap = &netdev->u.tap;
    queues = tap->has_queues ? tap->queues : 1;
    ...
    if (tap->ifname) {
        pstrcpy(ifname, sizeof ifname, tap->ifname);
    } else {
        ifname[0] = '\0';
    }

    for (i = 0; i < queues; i++) {
        fd = net_tap_init(tap, &vnet_hdr, i >= 1 ? "no" : script,
                          ifname, sizeof ifname, queues > 1, errp);
        if (fd == -1) {
            return -1;
        }
        ...
        net_init_tap_one(tap, peer, "tap", name, ifname,
                         i >= 1 ? "no" : script,
                         i >= 1 ? "no" : downscript,
                         vhostfdname, vnet_hdr, fd, &err);
        ...
    }

    return 0;
}

static int net_tap_init(const NetdevTapOptions *tap, int *vnet_hdr,
                        const char *setup_script, char *ifname,
                        size_t ifname_sz, int mq_required, Error **errp)
{
    ...
    fd = RETRY_ON_EINTR(tap_open(ifname, ifname_sz, vnet_hdr, vnet_hdr_required,
                      mq_required, errp));
    if (fd < 0) {
        return -1;
    }
    ...
    return fd;
}

static void net_init_tap_one(const NetdevTapOptions *tap, NetClientState *peer,
                             const char *model, const char *name,
                             const char *ifname, const char *script,
                             const char *downscript, const char *vhostfdname,
                             int vnet_hdr, int fd, Error **errp)
{
    ...
    TAPState *s = net_tap_fd_init(peer, model, name, fd, vnet_hdr);
    ...
}

//#0  net_tap_fd_init (peer=0x0, model=0x555556122e15 "tap", name=0x55555711cb60 "net", fd=0xb, vnet_hdr=0x1) at ../net/tap.c:417
//#1  0x0000555555b8e095 in net_init_tap_one (tap=0x55555711c610, peer=0x0, model=0x555556122e15 "tap", name=0x55555711cb60 "net",
//    ifname=0x7fffffffd3f0 "tap_for_l1", script=0x555556efa360 "no", downscript=0x555556ef9280 "no", vhostfdname=0x0, vnet_hdr=0x1, fd=0xb, errp=0x7fffffffd478)
//    at ../net/tap.c:707
//#2  0x0000555555b8f150 in net_init_tap (netdev=0x55555711c600, name=0x55555711cb60 "net", peer=0x0, errp=0x555556e83800 <error_fatal>) at ../net/tap.c:1021
//#3  0x0000555555b85242 in net_client_init1 (netdev=0x55555711c600, is_netdev=0x1, errp=0x555556e83800 <error_fatal>) at ../net/net.c:1320
//#4  0x0000555555b855ed in net_client_init (opts=0x555556ef8f20, is_netdev=0x1, errp=0x555556e83800 <error_fatal>) at ../net/net.c:1428
//#5  0x0000555555b86240 in net_init_netdev (dummy=0x0, opts=0x555556ef8f20, errp=0x555556e83800 <error_fatal>) at ../net/net.c:1747
//#6  0x0000555555f6dccd in qemu_opts_foreach (list=0x555556d7fcc0 <qemu_netdev_opts>, func=0x555555b861d7 <net_init_netdev>, opaque=0x0,
//    errp=0x555556e83800 <error_fatal>) at ../util/qemu-option.c:1135
//#7  0x0000555555b86774 in net_init_clients () at ../net/net.c:1857
//#8  0x0000555555b32fb0 in qemu_create_late_backends () at ../system/vl.c:2011
//#9  0x0000555555b37745 in qemu_init (argc=0x26, argv=0x7fffffffd968) at ../system/vl.c:3712
//#10 0x0000555555d92c58 in main (argc=0x26, argv=0x7fffffffd968) at ../system/main.c:47
//#11 0x00007ffff7b62ca8 in __libc_start_call_main (main=main@entry=0x555555d92c38 <main>, argc=argc@entry=0x26, argv=argv@entry=0x7fffffffd968)
//    at ../sysdeps/nptl/libc_start_call_main.h:58
//#12 0x00007ffff7b62d65 in __libc_start_main_impl (main=0x555555d92c38 <main>, argc=0x26, argv=0x7fffffffd968, init=<optimized out>, fini=<optimized out>,
//    rtld_fini=<optimized out>, stack_end=0x7fffffffd958) at ../csu/libc-start.c:360
//#13 0x000055555584b661 in _start ()
static TAPState *net_tap_fd_init(NetClientState *peer,
                                 const char *model,
                                 const char *name,
                                 int fd,
                                 int vnet_hdr)
{
    NetClientState *nc;
    TAPState *s;

    nc = qemu_new_net_client(&net_tap_info, peer, model, name);

    s = DO_UPCAST(TAPState, nc, nc);

    s->fd = fd;
    s->host_vnet_hdr_len = vnet_hdr ? sizeof(struct virtio_net_hdr) : 0;
    s->using_vnet_hdr = false;
    s->has_ufo = tap_probe_has_ufo(s->fd);
    s->has_uso = tap_probe_has_uso(s->fd);
    s->enabled = true;
    tap_set_offload(&s->nc, 0, 0, 0, 0, 0, 0, 0);
    /*
     * Make sure host header length is set correctly in tap:
     * it might have been modified by another instance of qemu.
     */
    if (tap_probe_vnet_hdr_len(s->fd, s->host_vnet_hdr_len)) {
        tap_fd_set_vnet_hdr_len(s->fd, s->host_vnet_hdr_len);
    }
    tap_read_poll(s, true);
    s->vhost_net = NULL;

    s->exit.notify = tap_exit_notify;
    qemu_add_exit_notifier(&s->exit);

    return s;
}
```

可以看到，[**net_tap_fd_init()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/tap.c#L411) 会调用 [**qemu_new_net_client()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/net.c#L291) 创建 **struct NetClientState** 并将其挂入 `net_clients` 链表，随后通过 `DO_UPCAST` 将其包装为 **struct TAPState**。如上面的调用栈所示，此时 `peer` 为 `NULL`，即后端节点虽然已经就绪，但尚未与任何前端关联；这一关联要等到前端创建时解析 `netdev` 属性才会建立。

## 初始化前端

QEMU 会在 [**qemu_create_cli_devices()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/system/vl.c#L2620) 中初始化前端设备，即处理 `-device virtio-net-pci,netdev=hostnet0` 这样的选项。

具体地，它先通过 [**qemu_opts_foreach()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/util/qemu-option.c#L1125) 遍历 device 选项组，对每个选项调用 [**device_init_func()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/system/vl.c#L1196)，后者调用 [**qdev_device_add()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/system/qdev-monitor.c#L732) 将 **QemuOpts** 转换为 **QDict** 参数字典，随后进入 [**qdev_device_add_from_qdict()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/system/qdev-monitor.c#L618)。

**qdev_device_add_from_qdict()** 一口气完成了前端的三个阶段，可以对照后文一起看：

1. **初始化对象**：按 `driver` 字段的值 `virtio-net-pci` 调用 [**qdev_new()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/core/qdev.c#L148) 创建 QOM 对象。此时只完成了对象本身的初始化（DeviceState 通用字段 + 内嵌 vdev），还没有任何 virtqueue，也没有与后端发生联系，正是本节要讲的内容。
2. **设置属性**：继续解析 `netdev=hostnet0` 等剩余参数，把后端节点记录进 **VirtIONet** 的 `nic_conf.peers`，见[关联前后端](#关联前后端)
3. **实例化设备**：真正创建 virtqueue 与前端 `NetClientState`，并与后端节点互设 `peer`，见[实例化设备](#实例化设备)

根据前面可知，整个 **virtio-net-pci** 实际上由两个设备组成：**TYPE_VIRTIO_PCI** 类型的 virtio 传输层 PCI 实现，以及内嵌的 **TYPE_VIRTIO_NET** 类型的真正 virtio 网卡设备，因此自然需要初始化两个设备。由于 **TYPE_VIRTIO_PCI** 处在 **virtio-net-pci** 的继承链上，QOM 会在初始化 **virtio-net-pci** 的过程中顺带完成它的初始化；而 **TYPE_VIRTIO_NET** 是 **virtio-net-pci** 内嵌的子设备，则由 **virtio-net-pci** 的 instance_init 单独完成初始化。下面分别进行分析。

### virtio-net-pci 设备初始化

QEMU 在 `main()` 之前就已通过 `type_init()` 注册了 **virtio-net-pci** 的类型信息，如下所示：

```c
#define TYPE_VIRTIO_NET_PCI "virtio-net-pci-base"

static const VirtioPCIDeviceTypeInfo virtio_net_pci_info = {
    .base_name             = TYPE_VIRTIO_NET_PCI,
    .generic_name          = "virtio-net-pci",
    .transitional_name     = "virtio-net-pci-transitional",
    .non_transitional_name = "virtio-net-pci-non-transitional",
    .instance_size = sizeof(VirtIONetPCI),
    .instance_init = virtio_net_pci_instance_init,
    .class_init    = virtio_net_pci_class_init,
};

void virtio_pci_types_register(const VirtioPCIDeviceTypeInfo *t)
{
    char *base_name = NULL;
    TypeInfo base_type_info = {
        .name          = t->base_name,
        .parent        = t->parent ? t->parent : TYPE_VIRTIO_PCI,
        .instance_size = t->instance_size,
        .instance_init = t->instance_init,
        .instance_finalize = t->instance_finalize,
        .class_size    = t->class_size,
        .abstract      = true,
        .interfaces    = t->interfaces,
    };
    TypeInfo generic_type_info = {
        .name = t->generic_name,
        .parent = base_type_info.name,
        .class_init = virtio_pci_generic_class_init,
        .interfaces = (InterfaceInfo[]) {
            { INTERFACE_PCIE_DEVICE },
            { INTERFACE_CONVENTIONAL_PCI_DEVICE },
            { }
        },
    };

    ...
    base_type_info.class_init = virtio_pci_base_class_init;
    base_type_info.class_data = (void *)t;
    ...
    type_register(&base_type_info);
    if (generic_type_info.name) {
        type_register(&generic_type_info);
    }
}

static const TypeInfo virtio_pci_info = {
    .name          = TYPE_VIRTIO_PCI,
    .parent        = TYPE_PCI_DEVICE,
    .instance_size = sizeof(VirtIOPCIProxy),
    .class_init    = virtio_pci_class_init,
    .class_size    = sizeof(VirtioPCIClass),
    .abstract      = true,
};

static const TypeInfo pci_device_type_info = {
    .name = TYPE_PCI_DEVICE,
    .parent = TYPE_DEVICE,
    .instance_size = sizeof(PCIDevice),
    .abstract = true,
    .class_size = sizeof(PCIDeviceClass),
    .class_init = pci_device_class_init,
    .class_base_init = pci_device_class_base_init,
};

static const TypeInfo device_type_info = {
    .name = TYPE_DEVICE,
    .parent = TYPE_OBJECT,
    .instance_size = sizeof(DeviceState),
    .instance_init = device_initfn,
    .instance_post_init = device_post_init,
    .instance_finalize = device_finalize,
    .class_base_init = device_class_base_init,
    .class_init = device_class_init,
    .abstract = true,
    .class_size = sizeof(DeviceClass),
    .interfaces = (InterfaceInfo[]) {
        { TYPE_VMSTATE_IF },
        { TYPE_RESETTABLE_INTERFACE },
        { }
    }
};
```

可以看到，[**virtio_pci_types_register()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-pci.c#L2569) 会一次注册一族相关类型：抽象基类型 **virtio-net-pci-base**（即 TYPE_VIRTIO_NET_PCI，父类型为 TYPE_VIRTIO_PCI）和 generic 类型 **virtio-net-pci** 等，后两者的父类型均为该基类型。

当 qdev_new() 初始化 **virtio-net-pci** 对象时，QOM 的 [**object_init_with_type()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qom/object.c#L422) 会沿继承链 **virtio-net-pci** → **TYPE_VIRTIO_NET_PCI** → **TYPE_VIRTIO_PCI** → **TYPE_PCI_DEVICE** → **TYPE_DEVICE** → **TYPE_OBJECT** 逐层递归到基类，再在返回途中调用各层的 instance_init，因此执行顺序与继承方向相反，基类在前、派生类在后。这条链上只有 **TYPE_DEVICE** 与 **TYPE_VIRTIO_NET_PCI** 的 instance_init 非空，于是实际会先后调用 [**device_initfn()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/core/qdev.c#L652) 和 [**virtio_net_pci_instance_init()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-net-pci.c#L83)，如下所示：

```c
//#0  device_initfn (obj=0x555557d608f0) at ../hw/core/qdev.c:654
//#1  0x0000555555d9e754 in object_init_with_type (obj=0x555557d608f0,
//    ti=0x555556eef8e0) at ../qom/object.c:429
//#2  0x0000555555d9e736 in object_init_with_type (obj=0x555557d608f0,
//    ti=0x555556eb3ff0) at ../qom/object.c:425
//#3  0x0000555555d9e736 in object_init_with_type (obj=0x555557d608f0,
//    ti=0x555556ec1960) at ../qom/object.c:425
//#4  0x0000555555d9e736 in object_init_with_type (obj=0x555557d608f0,
//    ti=0x555556eec530) at ../qom/object.c:425
//#5  0x0000555555d9e736 in object_init_with_type (obj=0x555557d608f0,
//    ti=0x555556eec6f0) at ../qom/object.c:425
//#6  0x0000555555d9ecff in object_initialize_with_type (obj=0x555557d608f0,
//    size=0xa970, type=0x555556eec6f0) at ../qom/object.c:571
//#7  0x0000555555d9f4cf in object_new_with_type (type=0x555556eec6f0)
//    at ../qom/object.c:791
//#8  0x0000555555d9f533 in object_new (typename=0x555557d60370 "virtio-net-pci")
//    at ../qom/object.c:806
//#9  0x0000555555d9704f in qdev_new (name=0x555557d60370 "virtio-net-pci")
//    at ../hw/core/qdev.c:166
//#10 0x0000555555b26b33 in qdev_device_add_from_qdict (opts=0x555557ad3c80,
//    from_json=0x0, errp=0x7fffffffd4c0) at ../system/qdev-monitor.c:681
//#11 0x0000555555b26d40 in qdev_device_add (opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/qdev-monitor.c:737
//#12 0x0000555555b30f21 in device_init_func (opaque=0x0, opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:1200
//#13 0x0000555555f6dccd in qemu_opts_foreach (
//    list=0x555556d7d6a0 <qemu_device_opts>,
//    func=0x555555b30ef2 <device_init_func>, opaque=0x0,
//    errp=0x555556e83800 <error_fatal>) at ../util/qemu-option.c:1135
//#14 0x0000555555b34b34 in qemu_create_cli_devices () at ../system/vl.c:2637
//#15 0x0000555555b34d6b in qmp_x_exit_preconfig (
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:2706
//#16 0x0000555555b377ea in qemu_init (argc=0x26, argv=0x7fffffffd968)
//    at ../system/vl.c:3739
//#17 0x0000555555d92c58 in main (argc=0x26, argv=0x7fffffffd968)
//    at ../system/main.c:47
//#18 0x00007ffff7b62ca8 in __libc_start_call_main (
//    main=main@entry=0x555555d92c38 <main>, argc=argc@entry=0x26,
//    argv=argv@entry=0x7fffffffd968)
//    at ../sysdeps/nptl/libc_start_call_main.h:58
//#19 0x00007ffff7b62d65 in __libc_start_main_impl (main=0x555555d92c38 <main>,
//    argc=0x26, argv=0x7fffffffd968, init=<optimized out>,
//    fini=<optimized out>, rtld_fini=<optimized out>, stack_end=0x7fffffffd958)
//    at ../csu/libc-start.c:360
//#20 0x000055555584b661 in _start ()
static void device_initfn(Object *obj)
{
    DeviceState *dev = DEVICE(obj);

    if (phase_check(PHASE_MACHINE_READY)) {
        dev->hotplugged = 1;
        qdev_hot_added = true;
    }

    dev->instance_id_alias = -1;
    dev->realized = false;
    dev->allow_unplug_during_migration = false;

    QLIST_INIT(&dev->gpios);
    QLIST_INIT(&dev->clocks);
}

//#0  virtio_net_pci_instance_init (obj=0x555557d608f0)
//    at ../hw/virtio/virtio-net-pci.c:85
//#1  0x0000555555d9e754 in object_init_with_type (obj=0x555557d608f0,
//    ti=0x555556eec530) at ../qom/object.c:429
//#2  0x0000555555d9e736 in object_init_with_type (obj=0x555557d608f0,
//    ti=0x555556eec6f0) at ../qom/object.c:425
//#3  0x0000555555d9ecff in object_initialize_with_type (obj=0x555557d608f0,
//    size=0xa970, type=0x555556eec6f0) at ../qom/object.c:571
//#4  0x0000555555d9f4cf in object_new_with_type (type=0x555556eec6f0)
//    at ../qom/object.c:791
//#5  0x0000555555d9f533 in object_new (typename=0x555557d60370 "virtio-net-pci")
//    at ../qom/object.c:806
//#6  0x0000555555d9704f in qdev_new (name=0x555557d60370 "virtio-net-pci")
//    at ../hw/core/qdev.c:166
//#7  0x0000555555b26b33 in qdev_device_add_from_qdict (opts=0x555557ad3c80,
//    from_json=0x0, errp=0x7fffffffd4c0) at ../system/qdev-monitor.c:681
//#8  0x0000555555b26d40 in qdev_device_add (opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/qdev-monitor.c:737
//#9  0x0000555555b30f21 in device_init_func (opaque=0x0, opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:1200
//#10 0x0000555555f6dccd in qemu_opts_foreach (
//    list=0x555556d7d6a0 <qemu_device_opts>,
//    func=0x555555b30ef2 <device_init_func>, opaque=0x0,
//    errp=0x555556e83800 <error_fatal>) at ../util/qemu-option.c:1135
//#11 0x0000555555b34b34 in qemu_create_cli_devices () at ../system/vl.c:2637
//#12 0x0000555555b34d6b in qmp_x_exit_preconfig (
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:2706
//#13 0x0000555555b377ea in qemu_init (argc=0x26, argv=0x7fffffffd968)
//    at ../system/vl.c:3739
//#14 0x0000555555d92c58 in main (argc=0x26, argv=0x7fffffffd968)
//    at ../system/main.c:47
//#15 0x00007ffff7b62ca8 in __libc_start_call_main (
//    main=main@entry=0x555555d92c38 <main>, argc=argc@entry=0x26,
//    argv=argv@entry=0x7fffffffd968)
//    at ../sysdeps/nptl/libc_start_call_main.h:58
//#16 0x00007ffff7b62d65 in __libc_start_main_impl (main=0x555555d92c38 <main>,
//    argc=0x26, argv=0x7fffffffd968, init=<optimized out>,
//    fini=<optimized out>, rtld_fini=<optimized out>, stack_end=0x7fffffffd958)
//    at ../csu/libc-start.c:360
//#17 0x000055555584b661 in _start ()
static void virtio_net_pci_instance_init(Object *obj)
{
    VirtIONetPCI *dev = VIRTIO_NET_PCI(obj);

    virtio_instance_init_common(obj, &dev->vdev, sizeof(dev->vdev),
                                TYPE_VIRTIO_NET);
    object_property_add_alias(obj, "bootindex", OBJECT(&dev->vdev),
                              "bootindex");
}

void virtio_instance_init_common(Object *proxy_obj, void *data,
                                 size_t vdev_size, const char *vdev_name)
{
    DeviceState *vdev = data;

    object_initialize_child_with_props(proxy_obj, "virtio-backend", vdev,
                                       vdev_size, vdev_name, &error_abort,
                                       NULL);
    qdev_alias_all_properties(vdev, proxy_obj);
}
```

可以看到，几条 `object_init_with_type()` 帧正好勾勒出继承链的展开过程：从内到外依次对应 `device` → `pci-device` → `virtio-pci` → `virtio-net-pci-base` → `virtio-net-pci`。而 instance_init 按相反方向执行：**TYPE_DEVICE** 层调用 [**device_initfn()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/core/qdev.c#L652) 初始化 DeviceState 的通用字段。

而回到 **virtio-net-pci-base** 层，则调用 [**virtio_net_pci_instance_init()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-net-pci.c#L83)，把真正承载网卡语义的 **VirtIONet** 组织进 PCI 代理：一方面通过 [**virtio_instance_init_common()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio.c#L3206) 调用 [**object_initialize_child_with_props()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qom/object.c#L598)，把内嵌的 `dev->vdev` 以 **TYPE_VIRTIO_NET** 类型、`virtio-backend` 之名初始化为代理对象的子设备；另一方面通过 [**qdev_alias_all_properties()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/core/qdev-properties.c#L1076) 遍历 vdev 的属性表，把代理对象上尚不存在的属性逐个建为 alias。这样一来，`-device virtio-net-pci,netdev=hostnet0` 中的 `netdev` 等参数就可以直接作用到内部的 **VirtIONet** 设备上，而它与后端 `NetClientState` 的 peer 关联则留待随后的属性解析阶段建立。

有意思的是，子设备的名字虽然叫 “virtio-backend”，但它在网络拓扑上却是前端节点：这个名字是站在 PCI 传输层代理（**VirtIOPCIProxy**）的视角取的——对传输层而言，承载设备语义的 **VirtIONet** 是其“后端”实现。

至此 PCI 代理对象已初始化完成，但前端对象的 vdev 还只是个“空壳”：`nic_conf.peers` 仍是空的，也没有任何 virtqueue。而 vdev 自身的初始化正是在 **virtio_instance_init_common()** 中完成的，下面进一步展开。

### TYPE_VIRTIO_NET 设备初始化

前面 [**virtio_instance_init_common()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio.c#L3206) 中会调用 [**object_initialize_child_with_props()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qom/object.c#L598) 把内嵌的 `dev->vdev` 按 **TYPE_VIRTIO_NET** 类型进行初始化。类似地，QEMU 在 `main()` 之前也已通过 `type_init()` 注册了 **TYPE_VIRTIO_NET** 的类型信息，如下所示：

```c
static const TypeInfo virtio_net_info = {
    .name = TYPE_VIRTIO_NET,
    .parent = TYPE_VIRTIO_DEVICE,
    .instance_size = sizeof(VirtIONet),
    .instance_init = virtio_net_instance_init,
    .class_init = virtio_net_class_init,
};

static const TypeInfo virtio_device_info = {
    .name = TYPE_VIRTIO_DEVICE,
    .parent = TYPE_DEVICE,
    .instance_size = sizeof(VirtIODevice),
    .class_init = virtio_device_class_init,
    .instance_finalize = virtio_device_instance_finalize,
    .abstract = true,
    .class_size = sizeof(VirtioDeviceClass),
};

static const TypeInfo device_type_info = {
    .name = TYPE_DEVICE,
    .parent = TYPE_OBJECT,
    .instance_size = sizeof(DeviceState),
    .instance_init = device_initfn,
    .instance_post_init = device_post_init,
    .instance_finalize = device_finalize,
    .class_base_init = device_class_base_init,
    .class_init = device_class_init,
    .abstract = true,
    .class_size = sizeof(DeviceClass),
    .interfaces = (InterfaceInfo[]) {
        { TYPE_VMSTATE_IF },
        { TYPE_RESETTABLE_INTERFACE },
        { }
    }
};
```

可以看到，当 **object_initialize_child_with_props()** 初始化 **TYPE_VIRTIO_NET** 对象时，QOM 的 [**object_init_with_type()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qom/object.c#L422) 同样沿着继承链 **TYPE_VIRTIO_NET** → **TYPE_VIRTIO_DEVICE** → **TYPE_DEVICE** → **TYPE_OBJECT** 逐层递归到基类，再在返回途中调用各层的 `instance_init`。这条链上只有 **TYPE_DEVICE** 与 **TYPE_VIRTIO_NET** 的 `instance_init` 非空，于是会先后调用 [**device_initfn()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/core/qdev.c#L652) 和 [**virtio_net_instance_init()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/net/virtio-net.c#L3879)，如下所示：

```c
//#0  device_initfn (obj=0x555557d68de0) at ../hw/core/qdev.c:654
//#1  0x0000555555d9e754 in object_init_with_type (obj=0x555557d68de0,
//    ti=0x555556eef8e0) at ../qom/object.c:429
//#2  0x0000555555d9e736 in object_init_with_type (obj=0x555557d68de0,
//    ti=0x555556ee7b00) at ../qom/object.c:425
//#3  0x0000555555d9e736 in object_init_with_type (obj=0x555557d68de0,
//    ti=0x555556ee6ac0) at ../qom/object.c:425
//#4  0x0000555555d9ecff in object_initialize_with_type (obj=0x555557d68de0,
//    size=9336, type=0x555556ee6ac0) at ../qom/object.c:571
//#5  0x0000555555d9ed84 in object_initialize (data=0x555557d68de0, size=9336,
//    typename=0x55555615c70d "virtio-net-device") at ../qom/object.c:595
//#6  0x0000555555d9eedb in object_initialize_child_with_propsv (
//    parentobj=0x555557d608f0, propname=0x555556156dc6 "virtio-backend",
//    childobj=0x555557d68de0, size=9336,
//    type=0x55555615c70d "virtio-net-device",
//    errp=0x555556e837f8 <error_abort>, vargs=0x7fffffffd240)
//    at ../qom/object.c:625
//#7  0x0000555555d9ee6f in object_initialize_child_with_props (
//    parentobj=0x555557d608f0, propname=0x555556156dc6 "virtio-backend",
//    childobj=0x555557d68de0, size=9336,
//    type=0x55555615c70d "virtio-net-device", errp=0x555556e837f8 <error_abort>)
//    at ../qom/object.c:608
//#8  0x0000555555d04db0 in virtio_instance_init_common (
//    proxy_obj=0x555557d608f0, data=0x555557d68de0, vdev_size=9336,
//    vdev_name=0x55555615c70d "virtio-net-device") at ../hw/virtio/virtio.c:3211
//#9  0x0000555555d1665f in virtio_net_pci_instance_init (obj=0x555557d608f0)
//    at ../hw/virtio/virtio-net-pci.c:87
//#10 0x0000555555d9e754 in object_init_with_type (obj=0x555557d608f0,
//    ti=0x555556eec530) at ../qom/object.c:429
//#11 0x0000555555d9e736 in object_init_with_type (obj=0x555557d608f0,
//    ti=0x555556eec6f0) at ../qom/object.c:425
//#12 0x0000555555d9ecff in object_initialize_with_type (obj=0x555557d608f0,
//    size=43376, type=0x555556eec6f0) at ../qom/object.c:571
//#13 0x0000555555d9f4cf in object_new_with_type (type=0x555556eec6f0)
//    at ../qom/object.c:791
//#14 0x0000555555d9f533 in object_new (typename=0x555557d60370 "virtio-net-pci")
//    at ../qom/object.c:806
//#15 0x0000555555d9704f in qdev_new (name=0x555557d60370 "virtio-net-pci")
//    at ../hw/core/qdev.c:166
//#16 0x0000555555b26b33 in qdev_device_add_from_qdict (opts=0x555557ad3c80,
//    from_json=false, errp=0x7fffffffd4e0) at ../system/qdev-monitor.c:681
//#17 0x0000555555b26d40 in qdev_device_add (opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/qdev-monitor.c:737
//#18 0x0000555555b30f21 in device_init_func (opaque=0x0, opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:1200
//#19 0x0000555555f6dccd in qemu_opts_foreach (
//    list=0x555556d7d6a0 <qemu_device_opts>,
//    func=0x555555b30ef2 <device_init_func>, opaque=0x0,
//    errp=0x555556e83800 <error_fatal>) at ../util/qemu-option.c:1135
//#20 0x0000555555b34b34 in qemu_create_cli_devices () at ../system/vl.c:2637
//#21 0x0000555555b34d6b in qmp_x_exit_preconfig (
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:2706
//#22 0x0000555555b377ea in qemu_init (argc=38, argv=0x7fffffffd988)
//    at ../system/vl.c:3739
//#23 0x0000555555d92c58 in main (argc=38, argv=0x7fffffffd988)
//    at ../system/main.c:47
static void device_initfn(Object *obj)
{
    DeviceState *dev = DEVICE(obj);

    if (phase_check(PHASE_MACHINE_READY)) {
        dev->hotplugged = 1;
        qdev_hot_added = true;
    }

    dev->instance_id_alias = -1;
    dev->realized = false;
    dev->allow_unplug_during_migration = false;

    QLIST_INIT(&dev->gpios);
    QLIST_INIT(&dev->clocks);
}

//#0  virtio_net_instance_init (obj=0x555557d68de0)
//    at ../hw/net/virtio-net.c:3881
//#1  0x0000555555d9e754 in object_init_with_type (obj=0x555557d68de0,
//    ti=0x555556ee6ac0) at ../qom/object.c:429
//#2  0x0000555555d9ecff in object_initialize_with_type (obj=0x555557d68de0,
//    size=9336, type=0x555556ee6ac0) at ../qom/object.c:571
//#3  0x0000555555d9ed84 in object_initialize (data=0x555557d68de0, size=9336,
//    typename=0x55555615c70d "virtio-net-device") at ../qom/object.c:595
//#4  0x0000555555d9eedb in object_initialize_child_with_propsv (
//    parentobj=0x555557d608f0, propname=0x555556156dc6 "virtio-backend",
//    childobj=0x555557d68de0, size=9336,
//    type=0x55555615c70d "virtio-net-device",
//    errp=0x555556e837f8 <error_abort>, vargs=0x7fffffffd240)
//    at ../qom/object.c:625
//#5  0x0000555555d9ee6f in object_initialize_child_with_props (
//    parentobj=0x555557d608f0, propname=0x555556156dc6 "virtio-backend",
//    childobj=0x555557d68de0, size=9336,
//    type=0x55555615c70d "virtio-net-device", errp=0x555556e837f8 <error_abort>)
//    at ../qom/object.c:608
//#6  0x0000555555d04db0 in virtio_instance_init_common (
//    proxy_obj=0x555557d608f0, data=0x555557d68de0, vdev_size=9336,
//    vdev_name=0x55555615c70d "virtio-net-device") at ../hw/virtio/virtio.c:3211
//#7  0x0000555555d1665f in virtio_net_pci_instance_init (obj=0x555557d608f0)
//    at ../hw/virtio/virtio-net-pci.c:87
//#8  0x0000555555d9e754 in object_init_with_type (obj=0x555557d608f0,
//    ti=0x555556eec530) at ../qom/object.c:429
//#9  0x0000555555d9e736 in object_init_with_type (obj=0x555557d608f0,
//    ti=0x555556eec6f0) at ../qom/object.c:425
//#10 0x0000555555d9ecff in object_initialize_with_type (obj=0x555557d608f0,
//    size=43376, type=0x555556eec6f0) at ../qom/object.c:571
//#11 0x0000555555d9f4cf in object_new_with_type (type=0x555556eec6f0)
//    at ../qom/object.c:791
//#12 0x0000555555d9f533 in object_new (typename=0x555557d60370 "virtio-net-pci")
//    at ../qom/object.c:806
//#13 0x0000555555d9704f in qdev_new (name=0x555557d60370 "virtio-net-pci")
//    at ../hw/core/qdev.c:166
//#14 0x0000555555b26b33 in qdev_device_add_from_qdict (opts=0x555557ad3c80,
//    from_json=false, errp=0x7fffffffd4e0) at ../system/qdev-monitor.c:681
//#15 0x0000555555b26d40 in qdev_device_add (opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/qdev-monitor.c:737
//#16 0x0000555555b30f21 in device_init_func (opaque=0x0, opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:1200
//#17 0x0000555555f6dccd in qemu_opts_foreach (
//    list=0x555556d7d6a0 <qemu_device_opts>,
//    func=0x555555b30ef2 <device_init_func>, opaque=0x0,
//    errp=0x555556e83800 <error_fatal>) at ../util/qemu-option.c:1135
//#18 0x0000555555b34b34 in qemu_create_cli_devices () at ../system/vl.c:2637
//#19 0x0000555555b34d6b in qmp_x_exit_preconfig (
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:2706
//#20 0x0000555555b377ea in qemu_init (argc=38, argv=0x7fffffffd988)
//    at ../system/vl.c:3739
//#21 0x0000555555d92c58 in main (argc=38, argv=0x7fffffffd988)
//    at ../system/main.c:47
static void virtio_net_instance_init(Object *obj)
{
    VirtIONet *n = VIRTIO_NET(obj);

    /*
     * The default config_size is sizeof(struct virtio_net_config).
     * Can be overridden with virtio_net_set_config_size.
     */
    n->config_size = sizeof(struct virtio_net_config);
    device_add_bootindex_property(obj, &n->nic_conf.bootindex,
                                  "bootindex", "/ethernet-phy@0",
                                  DEVICE(n));

    ebpf_rss_init(&n->ebpf_rss);
}
```

可以看到，[**virtio_net_instance_init()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/net/virtio-net.c#L3879) 仅初始化了对象的必要字段；与 virtio-net-pci 一样，此时的 vdev 也还只是个“空壳”：没有任何 virtqueue 与前端 `NetClientState`。至此前端对象初始化完成，接下来才轮到属性解析，把 `netdev=hostnet0` 真正落到实处。

## 关联前后端

前端对象初始化完成后，[**qdev_device_add_from_qdict()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/system/qdev-monitor.c#L618) 会复制一份参数字典，并去掉 `driver`、`bus`、`id` 这三个此前已分别用于查找类型、查找总线和注册 id 的字段，再把剩余参数（这里只有 `netdev=hostnet0`）交给 [**object_set_properties_from_keyval()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qom/object_interfaces.c#L64) 逐个设置，如下所示：

```c
DeviceState *qdev_device_add_from_qdict(const QDict *opts,
                                        bool from_json, Error **errp)
{
    ...
    /* create device */
    dev = qdev_new(driver);
    ...
    /* set properties */
    dev->opts = qdict_clone_shallow(opts);
    qdict_del(dev->opts, "driver");
    qdict_del(dev->opts, "bus");
    qdict_del(dev->opts, "id");

    object_set_properties_from_keyval(&dev->parent_obj, dev->opts, from_json,
                                      errp);
    ...
}

void object_set_properties_from_keyval(Object *obj, const QDict *qdict,
                                       bool from_json, Error **errp)
{
    Visitor *v;
    if (from_json) {
        v = qobject_input_visitor_new(QOBJECT(qdict));
    } else {
        v = qobject_input_visitor_new_keyval(QOBJECT(qdict));
    }
    object_set_properties_from_qdict(obj, qdict, v, errp);
    visit_free(v);
}

static void object_set_properties_from_qdict(Object *obj, const QDict *qdict,
                                             Visitor *v, Error **errp)
{
    const QDictEntry *e;

    if (!visit_start_struct(v, NULL, NULL, 0, errp)) {
        return;
    }
    for (e = qdict_first(qdict); e; e = qdict_next(qdict, e)) {
        if (!object_property_set(obj, e->key, v, errp)) {
            goto out;
        }
    }
    visit_check_struct(v, errp);
out:
    visit_end_struct(v, NULL);
}

bool object_property_set(Object *obj, const char *name, Visitor *v,
                         Error **errp)
{
    ERRP_GUARD();
    ObjectProperty *prop = object_property_find_err(obj, name, errp);

    if (prop == NULL) {
        return false;
    }

    if (!prop->set) {
        error_setg(errp, "Property '%s.%s' is not writable",
                   object_get_typename(obj), name);
        return false;
    }
    prop->set(obj, v, name, prop->opaque, errp);
    return !*errp;
}
```

可以看到，其会根据命令行参数，依次调用相关参数的 **set()** 回调函数。不过 **netdev** 这个名字并不属于 **VirtIONetPCI**，而是属于内嵌的 **VirtIONet**：它定义在 VirtIONet 的类属性表里，上一节[初始化前端](#初始化前端)时 `qdev_alias_all_properties()` 已经把它别名到了 PCI 代理对象上。所以这里 `object_property_set()` 命中的是一个 alias 属性，调用会先转到 vdev 上，再由 vdev 的字段属性处理。

先看 **netdev** 属性的来历：[**virtio_net_class_init()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/net/virtio-net.c#L4023) 调用 [**device_class_set_props()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/core/qdev-properties.c#L1065) 注册属性表，其中 `DEFINE_NIC_PROPERTIES(VirtIONet, nic_conf)` 展开出 `mac` 与 `netdev` 两项，`netdev` 对应 **VirtIONet** 的 `nic_conf.peers` 成员，类型为 **NICPeers**，属性描述符为 `qdev_prop_netdev`：

```c
#define DEFINE_PROP(_name, _state, _field, _prop, _type, ...) {  \
        .name      = (_name),                                    \
        .info      = &(_prop),                                   \
        .offset    = offsetof(_state, _field)                    \
            + type_check(_type, typeof_field(_state, _field)),   \
        __VA_ARGS__                                              \
        }

const PropertyInfo qdev_prop_netdev = {
    .name  = "str",
    .description = "ID of a netdev to use as a backend",
    .get   = get_netdev,
    .set   = set_netdev,
};

#define DEFINE_PROP_NETDEV(_n, _s, _f)             \
    DEFINE_PROP(_n, _s, _f, qdev_prop_netdev, NICPeers)

#define DEFINE_NIC_PROPERTIES(_state, _conf)                            \
    DEFINE_PROP_MACADDR("mac",   _state, _conf.macaddr),                \
    DEFINE_PROP_NETDEV("netdev", _state, _conf.peers)

static Property virtio_net_properties[] = {
    ...
    DEFINE_NIC_PROPERTIES(VirtIONet, nic_conf),
    ...
    DEFINE_PROP_END_OF_LIST(),
};

static void virtio_net_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    VirtioDeviceClass *vdc = VIRTIO_DEVICE_CLASS(klass);

    device_class_set_props(dc, virtio_net_properties);
    ...
}

typedef struct NICPeers {
    NetClientState *ncs[MAX_QUEUE_NUM];
    int32_t queues;
} NICPeers;
```

由于 `nic_conf.peers` 就是 **NICPeers** 类型，因此设置属性时最终读写落在 **VirtIONet** 结构体中的这一小块内存上，调用栈如下所示：

```c
//#0  set_netdev (obj=0x555557d68de0, v=0x5555571385a0,
//    name=0x555557d6c100 "netdev",
//    opaque=0x555556da1e68 <virtio_net_properties+2376>, errp=0x7fffffffd4c0)
//    at ../hw/core/qdev-properties-system.c:394
//#1  0x0000555555d93e67 in field_prop_set (obj=0x555557d68de0,
//    v=0x5555571385a0, name=0x555557d6c100 "netdev",
//    opaque=0x555556da1e68 <virtio_net_properties+2376>, errp=0x7fffffffd4c0)
//    at ../hw/core/qdev-properties.c:88
//#2  0x0000555555da0e6f in object_property_set (obj=0x555557d68de0,
//    name=0x555557d6c100 "netdev", v=0x5555571385a0, errp=0x7fffffffd4c0)
//    at ../qom/object.c:1472
//#3  0x0000555555da4034 in property_set_alias (obj=0x555557d608f0,
//    v=0x55555710fb60, name=0x555557d6ed40 "netdev", opaque=0x555557d6c0e0,
//    errp=0x7fffffffd4c0) at ../qom/object.c:2799
//#4  0x0000555555da0e6f in object_property_set (obj=0x555557d608f0,
//    name=0x555557d6ed40 "netdev", v=0x55555710fb60, errp=0x7fffffffd4c0)
//    at ../qom/object.c:1472
//#5  0x0000555555da476b in object_set_properties_from_qdict (
//    obj=0x555557d608f0, qdict=0x555557d6ee00, v=0x55555710fb60,
//    errp=0x7fffffffd4c0) at ../qom/object_interfaces.c:55
//#6  0x0000555555da4866 in object_set_properties_from_keyval (
//    obj=0x555557d608f0, qdict=0x555557d6ee00, from_json=0x0,
//    errp=0x7fffffffd4c0) at ../qom/object_interfaces.c:73
//#7  0x0000555555b26c7d in qdev_device_add_from_qdict (opts=0x555557ad3c80,
//    from_json=0x0, errp=0x7fffffffd4c0) at ../system/qdev-monitor.c:712
//#8  0x0000555555b26d40 in qdev_device_add (opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/qdev-monitor.c:737
//#9  0x0000555555b30f21 in device_init_func (opaque=0x0, opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:1200
//#10 0x0000555555f6dccd in qemu_opts_foreach (
//    list=0x555556d7d6a0 <qemu_device_opts>,
//    func=0x555555b30ef2 <device_init_func>, opaque=0x0,
//    errp=0x555556e83800 <error_fatal>) at ../util/qemu-option.c:1135
//#11 0x0000555555b34b34 in qemu_create_cli_devices () at ../system/vl.c:2637
//#12 0x0000555555b34d6b in qmp_x_exit_preconfig (
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:2706
//#13 0x0000555555b377ea in qemu_init (argc=0x26, argv=0x7fffffffd968)
//    at ../system/vl.c:3739
//#14 0x0000555555d92c58 in main (argc=0x26, argv=0x7fffffffd968)
//    at ../system/main.c:47
//#15 0x00007ffff7b62ca8 in __libc_start_call_main (
//    main=main@entry=0x555555d92c38 <main>, argc=argc@entry=0x26,
//    argv=argv@entry=0x7fffffffd968)
//    at ../sysdeps/nptl/libc_start_call_main.h:58
//#16 0x00007ffff7b62d65 in __libc_start_main_impl (main=0x555555d92c38 <main>,
//    argc=0x26, argv=0x7fffffffd968, init=<optimized out>,
//    fini=<optimized out>, rtld_fini=<optimized out>, stack_end=0x7fffffffd958)
//    at ../csu/libc-start.c:360
//#17 0x000055555584b661 in _start ()
static void set_netdev(Object *obj, Visitor *v, const char *name,
                       void *opaque, Error **errp)
{
    Property *prop = opaque;
    NICPeers *peers_ptr = object_field_prop_ptr(obj, prop);
    NetClientState **ncs = peers_ptr->ncs;
    ...
    queues = qemu_find_net_clients_except(str, peers,
                                          NET_CLIENT_DRIVER_NIC,
                                          MAX_QUEUE_NUM);
    ...
    for (i = 0; i < queues; i++) {
        ...
        ncs[i] = peers[i];
        ncs[i]->queue_index = i;
    }

    peers_ptr->queues = queues;
    ...
}
```

从栈上可以看到，`object_set_properties_from_qdict()` 对 PCI 代理对象调用 `object_property_set(proxy, "netdev", v, errp)`，属性查找命中的是 alias 属性，于是进入 [**property_set_alias()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/qom/object.c#L2793)，取出别名记录的目标对象与目标属性名（即 `vdev` 与 `"netdev"`），再以 `object_property_set(vdev, "netdev", alias_v, errp)` 转发。`alias_v` 是由 `visitor_forward_field()` 包装出的转发 Visitor，因此 vdev 侧的 set 回调读到的仍是同样的字符串，最终落到 [**set_netdev()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/core/qdev-properties-system.c#L391)。

而 **set_netdev()** 则根据 `netdev` 参数的值调用 [**qemu_find_net_clients_except()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/net.c#L918)，在全局 `net_clients` 链表中按名字找出所有类型不是 `NET_CLIENT_DRIVER_NIC` 的同名节点（多队列 tap 会对应多个同名 `NetClientState`，队列数即由此得到），再把这些节点的指针依次写入 `peers_ptr->ncs[]`，并记录 `queue_index` 与 `queues`。

需要强调的是：**这一步只是“登记”，还没有把两端真正连起来**。`set_netdev()` 只保存后端的 `NetClientState` 指针，并要求这些后端节点的 `peer` 尚为 NULL；前端自己的 `NetClientState` 要到 realize 阶段才会创建，届时才与后端互设 `peer`。

## 实例化设备

正如前面所说，[**qdev_device_add_from_qdict()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/system/qdev-monitor.c#L618) 在设置完设备属性后，会调用 [**qdev_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/core/qdev.c#L280) 对设备进行实例化：

```c
bool qdev_realize(DeviceState *dev, BusState *bus, Error **errp)
{
    assert(!dev->realized && !dev->parent_bus);

    if (bus) {
        if (!qdev_set_parent_bus(dev, bus, errp)) {
            return false;
        }
    } else {
        assert(!DEVICE_GET_CLASS(dev)->bus_type);
    }

    return object_property_set_bool(OBJECT(dev), "realized", true, errp);
}
```

它只做两件事：若指定了父总线，先通过 [**qdev_set_parent_bus()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/core/qdev.c#L109) 把设备挂上去；然后把 QOM 属性 `realized` 置为 `true`。真正的实例化逻辑挂在这个属性上，由 **TYPE_DEVICE** 的 class_init 注册：

```c
static const TypeInfo device_type_info = {
    .name = TYPE_DEVICE,
    ...
    .class_init = device_class_init,
    ...
};

static void device_class_init(ObjectClass *class, void *data)
{
    ...
    object_class_property_add_bool(class, "realized",
                                   device_get_realized, device_set_realized);
    ...
}
```

也就是说，最终的实例化工作由 [**device_set_realized()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/core/qdev.c#L470) 完成，其主体逻辑如下：

```c
static void device_set_realized(Object *obj, bool value, Error **errp)
{
    ...
    DeviceState *dev = DEVICE(obj);
    DeviceClass *dc = DEVICE_GET_CLASS(dev);
    ...
    if (value && !dev->realized) {
        ...
        if (dc->realize) {
            dc->realize(dev, &local_err);
            ...
        }
        ...
        QLIST_FOREACH(bus, &dev->child_bus, sibling) {
            if (!qbus_realize(bus, errp)) {
                goto child_realize_fail;
            }
        }
        ...
       qatomic_store_release(&dev->realized, value);

    } else if (!value && dev->realized) {

        /*
         * Change the value so that any concurrent users are aware
         * that the device is going to be unrealized
         *
         * TODO: change .realized property to enum that states
         * each phase of the device realization/unrealization
         */

        qatomic_set(&dev->realized, value);
        /*
         * Ensure that concurrent users see this update prior to
         * any other changes done by unrealize.
         */
        smp_wmb();

        QLIST_FOREACH(bus, &dev->child_bus, sibling) {
            qbus_unrealize(bus);
        }
        ...
        if (dc->unrealize) {
            dc->unrealize(dev);
        }
        ...
    }
    ...
}
```

可以看到，其核心逻辑就是调用注册在 **TYPE_DEVICE** 上的回调函数 `dc->realize()`。

### 注册回调函数

根据前面可知，**virtio-net-pci** 实际上由两个设备构成：**TYPE_VIRTIO_PCI** 类型的 virtio 传输层设备，以及内嵌的 **TYPE_VIRTIO_NET** 类型的真正 virtio 网卡设备，因此两者会分别注册自己的回调函数，下面分别进行分析。

#### virtio-net-pci 设备类型链

对于 **virtio-net-pci**，其类型链为 `virtio-net-pci` → **TYPE_VIRTIO_NET_PCI** → **TYPE_VIRTIO_PCI** → **TYPE_PCI_DEVICE** → **TYPE_DEVICE** → **TYPE_OBJECT**。其中有多层都以不同的方式参与实例化，这里逐层进行分析。

##### TYPE_PCI_DEVICE

这一层的 class_init 把 `DeviceClass::realize` 设为 [**pci_qdev_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/pci/pci.c#L2031)：

```c
static const TypeInfo pci_device_type_info = {
    .name = TYPE_PCI_DEVICE,
    ...
    .class_init = pci_device_class_init,
    ...
};

static void pci_device_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *k = DEVICE_CLASS(klass);

    k->realize = pci_qdev_realize;
    ...
}

static void pci_qdev_realize(DeviceState *qdev, Error **errp)
{
    PCIDevice *pci_dev = (PCIDevice *)qdev;
    PCIDeviceClass *pc = PCI_DEVICE_GET_CLASS(pci_dev);
    ...
    if (pc->realize) {
        pc->realize(pci_dev, &local_err);
        if (local_err) {
            error_propagate(errp, local_err);
            do_pci_unregister_device(pci_dev);
            return;
        }
    }
    ...
}
```

可以看到，TYPE_PCI_DEVICE 通过 [**pci_device_class_init()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/pci/pci.c#L2628) 把 `DeviceClass::realize` 设为 [**pci_qdev_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/pci/pci.c#L2031)；后者完成通用 PCI 工作后，再通过 `pc->realize()` 把控制权交给具体设备。

##### TYPE_VIRTIO_PCI

这一层在 [**virtio_pci_class_init()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-pci.c#L2504) 中注册 `PCIDeviceClass::realize` 与 `DeviceClass::realize` 两层回调：

```c
static const TypeInfo virtio_pci_info = {
    .name          = TYPE_VIRTIO_PCI,
    ...
    .class_init    = virtio_pci_class_init,
    ...
};

static void virtio_pci_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    PCIDeviceClass *k = PCI_DEVICE_CLASS(klass);
    VirtioPCIClass *vpciklass = VIRTIO_PCI_CLASS(klass);
    ...
    k->realize = virtio_pci_realize;
    ...
    device_class_set_parent_realize(dc, virtio_pci_dc_realize,
                                    &vpciklass->parent_dc_realize);
    ...
}

static void virtio_pci_dc_realize(DeviceState *qdev, Error **errp)
{
    VirtioPCIClass *vpciklass = VIRTIO_PCI_GET_CLASS(qdev);
    ...
    vpciklass->parent_dc_realize(qdev, errp);
}

static void virtio_pci_realize(PCIDevice *pci_dev, Error **errp)
{
    VirtIOPCIProxy *proxy = VIRTIO_PCI(pci_dev);
    VirtioPCIClass *k = VIRTIO_PCI_GET_CLASS(pci_dev);
    ...
    if (k->realize) {
        k->realize(proxy, errp);
    }
}
```

可以看到，这里注册了两层回调，而且都是**包装**而非简单覆盖：

- 把 `PCIDeviceClass::realize` 设为 [**virtio_pci_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-pci.c#L2272)，于是 **pci_qdev_realize()** 处理完通用 PCI 逻辑后就会调用它
- [**device_class_set_parent_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/core/qdev.c#L855) 把 `DeviceClass::realize` 换成 [**virtio_pci_dc_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-pci.c#L2490)，同时把原来的 `pci_qdev_realize()` 存进 `vpciklass->parent_dc_realize`。因此它并没有丢掉父类逻辑：调用完 **virtio_pci_dc_realize()** 后再调用 `parent_dc_realize()` 回到 **pci_qdev_realize()**。
- [**virtio_pci_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-pci.c#L2272) 最后调用 `k->realize(proxy, errp)`，即具体设备注册在 **VirtioPCIClass** 上的回调。

所以这一层的调用顺序是 `device_set_realized()` → `virtio_pci_dc_realize()` → `pci_qdev_realize()` → `virtio_pci_realize()` → `VirtioPCIClass::realize`。

##### TYPE_VIRTIO_NET_PCI

这一层的 class_init 把 `VirtioPCIClass::realize` 设为 [**virtio_net_pci_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-net-pci.c#L49)：

```c
static const VirtioPCIDeviceTypeInfo virtio_net_pci_info = {
    .base_name             = TYPE_VIRTIO_NET_PCI,
    .generic_name          = "virtio-net-pci",
    .transitional_name     = "virtio-net-pci-transitional",
    .non_transitional_name = "virtio-net-pci-non-transitional",
    .instance_size = sizeof(VirtIONetPCI),
    .instance_init = virtio_net_pci_instance_init,
    .class_init    = virtio_net_pci_class_init,
};

void virtio_pci_types_register(const VirtioPCIDeviceTypeInfo *t)
{
    char *base_name = NULL;
    TypeInfo base_type_info = {
        .name          = t->base_name,
        .parent        = t->parent ? t->parent : TYPE_VIRTIO_PCI,
        .instance_size = t->instance_size,
        .instance_init = t->instance_init,
        .instance_finalize = t->instance_finalize,
        .class_size    = t->class_size,
        .abstract      = true,
        .interfaces    = t->interfaces,
    };
    ...
    base_type_info.class_init = virtio_pci_base_class_init;
    base_type_info.class_data = (void *)t;

    type_register(&base_type_info);
    ...
}

static void virtio_pci_base_class_init(ObjectClass *klass, void *data)
{
    const VirtioPCIDeviceTypeInfo *t = data;
    if (t->class_init) {
        t->class_init(klass, NULL);
    }
}

static void virtio_net_pci_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    PCIDeviceClass *k = PCI_DEVICE_CLASS(klass);
    VirtioPCIClass *vpciklass = VIRTIO_PCI_CLASS(klass);
    ...
    vpciklass->realize = virtio_net_pci_realize;
}
```

因此，最终 `virtio-net-pci` 的实例化顺序是 `device_set_realized()` → `virtio_pci_dc_realize()` → `pci_qdev_realize()` → `virtio_pci_realize()` → `virtio_net_pci_realize()`。

#### TYPE_VIRTIO_NET 设备类型链

对于内嵌的 TYPE_VIRTIO_NET 设备，其类型链为 **TYPE_VIRTIO_NET** → **TYPE_VIRTIO_DEVICE** → **TYPE_DEVICE** → **TYPE_OBJECT**。下面逐层分析其注册逻辑。

##### TYPE_VIRTIO_DEVICE

这一层在 [**virtio_device_class_init()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio.c#L3938) 中把 `DeviceClass::realize` 设为 [**virtio_device_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio.c#L3738)：

```c
static const TypeInfo virtio_device_info = {
    .name = TYPE_VIRTIO_DEVICE,
    .parent = TYPE_DEVICE,
    ...
    .class_init = virtio_device_class_init,
    ...
};

static void virtio_device_class_init(ObjectClass *klass, void *data)
{
    ...
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = virtio_device_realize;
    ...
}


static void virtio_device_realize(DeviceState *dev, Error **errp)
{
    VirtIODevice *vdev = VIRTIO_DEVICE(dev);
    VirtioDeviceClass *vdc = VIRTIO_DEVICE_GET_CLASS(dev);
    ...
    if (vdc->realize != NULL) {
        vdc->realize(dev, &err);
        if (err != NULL) {
            error_propagate(errp, err);
            return;
        }
    }
    ...
}
```

可以看到，TYPE_VIRTIO_DEVICE 会将 `DeviceClass::realize` 设为 [**virtio_device_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio.c#L3738)。**virtio_device_realize()** 会完成一些通用的 virtio 实例化工作，中间调用 `vdc->realize()`，把控制权交给具体设备。

##### TYPE_VIRTIO_NET

这一层的 class_init 把 `VirtioDeviceClass::realize` 设为 [**virtio_net_device_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/net/virtio-net.c#L3656)：

```c
static const TypeInfo virtio_net_info = {
    .name = TYPE_VIRTIO_NET,
    .parent = TYPE_VIRTIO_DEVICE,
    ...
    .class_init = virtio_net_class_init,
};

static void virtio_net_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    VirtioDeviceClass *vdc = VIRTIO_DEVICE_CLASS(klass);
    ...
    vdc->realize = virtio_net_device_realize;
    ...
}
```

因此，最终 TYPE_VIRTIO_NET 设备的实例化顺序是 `device_set_realized()` → `virtio_device_realize()` → `virtio_net_device_realize()`。

### 回调逻辑

#### virtio-net-pci 设备的回调

##### device_set_realized

[**device_set_realized()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/core/qdev.c#L470) 是整个流程的入口，也是设备 `realized` 属性的 setter：`value` 为 `true` 表示实例化，即将设备从“创建”状态转换为真正可以工作的状态；`false` 则表示反实例化，如下所示：

```c
//#0  device_set_realized (obj=0x555557d608f0, value=true, errp=0x7fffffffd4e0)
//    at ../hw/core/qdev.c:472
//#1  0x0000555555da30a8 in property_set_bool (obj=0x555557d608f0,
//    v=0x55555710fb60, name=0x5555561775c9 "realized", opaque=0x555556efcbc0,
//    errp=0x7fffffffd4e0) at ../qom/object.c:2358
//#2  0x0000555555da0e6f in object_property_set (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", v=0x55555710fb60, errp=0x7fffffffd4e0)
//    at ../qom/object.c:1472
//#3  0x0000555555da593c in object_property_set_qobject (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", value=0x555556ef8ca0, errp=0x7fffffffd4e0)
//    at ../qom/qom-qobject.c:28
//#4  0x0000555555da11f5 in object_property_set_bool (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", value=true, errp=0x7fffffffd4e0)
//    at ../qom/object.c:1541
//#5  0x0000555555d97516 in qdev_realize (dev=0x555557d608f0,
//    bus=0x555557ca2d70, errp=0x7fffffffd4e0) at ../hw/core/qdev.c:292
//#6  0x0000555555b26ca0 in qdev_device_add_from_qdict (opts=0x555557ad3c80,
//    from_json=false, errp=0x7fffffffd4e0) at ../system/qdev-monitor.c:718
//#7  0x0000555555b26d40 in qdev_device_add (opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/qdev-monitor.c:737
//#8  0x0000555555b30f21 in device_init_func (opaque=0x0, opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:1200
//#9  0x0000555555f6dccd in qemu_opts_foreach (
//    list=0x555556d7d6a0 <qemu_device_opts>,
//    func=0x555555b30ef2 <device_init_func>, opaque=0x0,
//    errp=0x555556e83800 <error_fatal>) at ../util/qemu-option.c:1135
//#10 0x0000555555b34b34 in qemu_create_cli_devices () at ../system/vl.c:2637
//#11 0x0000555555b34d6b in qmp_x_exit_preconfig (
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:2706
//#12 0x0000555555b377ea in qemu_init (argc=38, argv=0x7fffffffd988)
//    at ../system/vl.c:3739
//#13 0x0000555555d92c58 in main (argc=38, argv=0x7fffffffd988)
//    at ../system/main.c:47
static void device_set_realized(Object *obj, bool value, Error **errp)
{
    DeviceState *dev = DEVICE(obj);
    DeviceClass *dc = DEVICE_GET_CLASS(dev);
    HotplugHandler *hotplug_ctrl;
    BusState *bus;
    ...
    if (value && !dev->realized) {
        ...
        if (dc->realize) {
            dc->realize(dev, &local_err);
            if (local_err != NULL) {
                goto fail;
            }
        }

        DEVICE_LISTENER_CALL(realize, Forward, dev);
        ...
        if (qdev_get_vmsd(dev)) {
            if (vmstate_register_with_alias_id(VMSTATE_IF(dev),
                                               VMSTATE_INSTANCE_ID_ANY,
                                               qdev_get_vmsd(dev), dev,
                                               dev->instance_id_alias,
                                               dev->alias_required_for_version,
                                               &local_err) < 0) {
                goto post_realize_fail;
            }
        }

        resettable_state_clear(&dev->reset);

        QLIST_FOREACH(bus, &dev->child_bus, sibling) {
            if (!qbus_realize(bus, errp)) {
                goto child_realize_fail;
            }
        }
        if (dev->hotplugged) {
            resettable_assert_reset(OBJECT(dev), RESET_TYPE_COLD);
            resettable_change_parent(OBJECT(dev), OBJECT(dev->parent_bus),
                                     NULL);
            resettable_release_reset(OBJECT(dev), RESET_TYPE_COLD);
        }
        dev->pending_deleted_event = false;

        if (hotplug_ctrl) {
            hotplug_handler_plug(hotplug_ctrl, dev, &local_err);
            if (local_err != NULL) {
                goto child_realize_fail;
            }
        }

        qatomic_store_release(&dev->realized, value);

    } else if (!value && dev->realized) {
        ...
    }
    ...
}
```

可以看到，其基于 `dev->realized` 保证只在状态真正变化时才执行。核心逻辑是完成必要的检查后，调用 `dc->realize()` 完成具体设备自己的实例化逻辑，然后完成相关的通知、注册和复位逻辑，并最终更新 `dev->realized` 完成状态更新。

##### virtio_pci_dc_realize

[**virtio_pci_dc_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-pci.c#L2490) 是 TYPE_VIRTIO_PCI 通过 [**device_class_set_parent_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/core/qdev.c#L855) 插在 TYPE_PCI_DEVICE 注册的 realize 函数之前的回调，负责处理 TYPE_VIRTIO_PCI 特有的逻辑，如下所示：

```c
//#0  virtio_pci_dc_realize (qdev=0x555557d608f0, errp=0x7fffffffd2b0)
//    at ../hw/virtio/virtio-pci.c:2492
//#1  0x0000555555d97ddc in device_set_realized (obj=0x555557d608f0, value=true,
//    errp=0x7fffffffd4e0) at ../hw/core/qdev.c:510
//#2  0x0000555555da30a8 in property_set_bool (obj=0x555557d608f0,
//    v=0x55555710fb60, name=0x5555561775c9 "realized", opaque=0x555556efcbc0,
//    errp=0x7fffffffd4e0) at ../qom/object.c:2358
//#3  0x0000555555da0e6f in object_property_set (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", v=0x55555710fb60, errp=0x7fffffffd4e0)
//    at ../qom/object.c:1472
//#4  0x0000555555da593c in object_property_set_qobject (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", value=0x555556ef8ca0, errp=0x7fffffffd4e0)
//    at ../qom/qom-qobject.c:28
//#5  0x0000555555da11f5 in object_property_set_bool (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", value=true, errp=0x7fffffffd4e0)
//    at ../qom/object.c:1541
//#6  0x0000555555d97516 in qdev_realize (dev=0x555557d608f0,
//    bus=0x555557ca2d70, errp=0x7fffffffd4e0) at ../hw/core/qdev.c:292
//#7  0x0000555555b26ca0 in qdev_device_add_from_qdict (opts=0x555557ad3c80,
//    from_json=false, errp=0x7fffffffd4e0) at ../system/qdev-monitor.c:718
//#8  0x0000555555b26d40 in qdev_device_add (opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/qdev-monitor.c:737
//#9  0x0000555555b30f21 in device_init_func (opaque=0x0, opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:1200
//#10 0x0000555555f6dccd in qemu_opts_foreach (
//    list=0x555556d7d6a0 <qemu_device_opts>,
//    func=0x555555b30ef2 <device_init_func>, opaque=0x0,
//    errp=0x555556e83800 <error_fatal>) at ../util/qemu-option.c:1135
//#11 0x0000555555b34b34 in qemu_create_cli_devices () at ../system/vl.c:2637
//#12 0x0000555555b34d6b in qmp_x_exit_preconfig (
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:2706
//#13 0x0000555555b377ea in qemu_init (argc=38, argv=0x7fffffffd988)
//    at ../system/vl.c:3739
//#14 0x0000555555d92c58 in main (argc=38, argv=0x7fffffffd988)
//    at ../system/main.c:47
static void virtio_pci_dc_realize(DeviceState *qdev, Error **errp)
{
    VirtioPCIClass *vpciklass = VIRTIO_PCI_GET_CLASS(qdev);
    VirtIOPCIProxy *proxy = VIRTIO_PCI(qdev);
    PCIDevice *pci_dev = &proxy->pci_dev;

    if (!(proxy->flags & VIRTIO_PCI_FLAG_DISABLE_PCIE) &&
        virtio_pci_modern(proxy)) {
        pci_dev->cap_present |= QEMU_PCI_CAP_EXPRESS;
    }

    vpciklass->parent_dc_realize(qdev, errp);
}
```

可以看到，其会根据 **TYPE_VIRTIO_PCI** 的 `flags` 判断是否为 PCIe 设备并需要设置 `cap_present` 字段；紧接着调用 `parent_dc_realize()`，即被替换掉的、原始由 TYPE_PCI_DEVICE 注册的 realize 函数 **pci_qdev_realize()**。

由于其他设备并没有该逻辑，但 **pci_qdev_realize()** 中依赖该字段进行相关 PCIe 设置，因此这个实例函数必须插入在 **pci_qdev_realize()** 之前从而优先完成执行。

##### pci_qdev_realize

[**pci_qdev_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/pci/pci.c#L2031) 是所有 PCI 设备共用的 realize 函数，由 **TYPE_PCI_DEVICE** 注册，负责与具体设备无关的通用 PCI 工作，逻辑如下：

```c
//#0  pci_qdev_realize (qdev=0x555557d608f0, errp=0x7fffffffd2b0)
//    at ../hw/pci/pci.c:2033
//#1  0x0000555555ae83ff in virtio_pci_dc_realize (qdev=0x555557d608f0,
//    errp=0x7fffffffd2b0) at ../hw/virtio/virtio-pci.c:2501
//#2  0x0000555555d97ddc in device_set_realized (obj=0x555557d608f0, value=true,
//    errp=0x7fffffffd4e0) at ../hw/core/qdev.c:510
//#3  0x0000555555da30a8 in property_set_bool (obj=0x555557d608f0,
//    v=0x55555710fb60, name=0x5555561775c9 "realized", opaque=0x555556efcbc0,
//    errp=0x7fffffffd4e0) at ../qom/object.c:2358
//#4  0x0000555555da0e6f in object_property_set (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", v=0x55555710fb60, errp=0x7fffffffd4e0)
//    at ../qom/object.c:1472
//#5  0x0000555555da593c in object_property_set_qobject (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", value=0x555556ef8ca0, errp=0x7fffffffd4e0)
//    at ../qom/qom-qobject.c:28
//#6  0x0000555555da11f5 in object_property_set_bool (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", value=true, errp=0x7fffffffd4e0)
//    at ../qom/object.c:1541
//#7  0x0000555555d97516 in qdev_realize (dev=0x555557d608f0,
//    bus=0x555557ca2d70, errp=0x7fffffffd4e0) at ../hw/core/qdev.c:292
//#8  0x0000555555b26ca0 in qdev_device_add_from_qdict (opts=0x555557ad3c80,
//    from_json=false, errp=0x7fffffffd4e0) at ../system/qdev-monitor.c:718
//#9  0x0000555555b26d40 in qdev_device_add (opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/qdev-monitor.c:737
//#10 0x0000555555b30f21 in device_init_func (opaque=0x0, opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:1200
//#11 0x0000555555f6dccd in qemu_opts_foreach (
//    list=0x555556d7d6a0 <qemu_device_opts>,
//    func=0x555555b30ef2 <device_init_func>, opaque=0x0,
//    errp=0x555556e83800 <error_fatal>) at ../util/qemu-option.c:1135
//#12 0x0000555555b34b34 in qemu_create_cli_devices () at ../system/vl.c:2637
//#13 0x0000555555b34d6b in qmp_x_exit_preconfig (
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:2706
//#14 0x0000555555b377ea in qemu_init (argc=38, argv=0x7fffffffd988)
//    at ../system/vl.c:3739
//#15 0x0000555555d92c58 in main (argc=38, argv=0x7fffffffd988)
//    at ../system/main.c:47
static void pci_qdev_realize(DeviceState *qdev, Error **errp)
{
    PCIDevice *pci_dev = (PCIDevice *)qdev;
    PCIDeviceClass *pc = PCI_DEVICE_GET_CLASS(pci_dev);
    ObjectClass *klass = OBJECT_CLASS(pc);
    ...
    pci_dev = do_pci_register_device(pci_dev,
                                     object_get_typename(OBJECT(qdev)),
                                     pci_dev->devfn, errp);
    if (pci_dev == NULL)
        return;

    if (pc->realize) {
        pc->realize(pci_dev, &local_err);
        if (local_err) {
            error_propagate(errp, local_err);
            do_pci_unregister_device(pci_dev);
            return;
        }
    }
    ...
    pci_set_power(pci_dev, true);

    pci_dev->msi_trigger = pci_msi_trigger;
}
```

可以看到，其首先调用 [**do_pci_register_device()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/pci/pci.c#L1139) 将其真正注册，即在总线上分配 devfn、创建 bus master 的 **AddressSpace** 与配置空间并挂入 `bus->devices[]` 等；然后调用 `pc->realize` 完成具体设备的工作；最后调用 [**pci_set_power()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/pci/pci.c#L2814) 给设备上电，从而后续驱动可以识别到设备。

##### virtio_pci_realize

[**virtio_pci_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-pci.c#L2272) 则是由 **TYPE_VIRTIO_PCI** 注册，负责所有 virtio-pci 传输层共有的实例化工作，如下所示：

```c
//#0  virtio_pci_realize (pci_dev=0x555557d608f0, errp=0x7fffffffd1f0)
//    at ../hw/virtio/virtio-pci.c:2274
//#1  0x0000555555a1b815 in pci_qdev_realize (qdev=0x555557d608f0,
//    errp=0x7fffffffd2b0) at ../hw/pci/pci.c:2093
//#2  0x0000555555ae83ff in virtio_pci_dc_realize (qdev=0x555557d608f0,
//    errp=0x7fffffffd2b0) at ../hw/virtio/virtio-pci.c:2501
//#3  0x0000555555d97ddc in device_set_realized (obj=0x555557d608f0, value=true,
//    errp=0x7fffffffd4e0) at ../hw/core/qdev.c:510
//#4  0x0000555555da30a8 in property_set_bool (obj=0x555557d608f0,
//    v=0x55555710fb60, name=0x5555561775c9 "realized", opaque=0x555556efcbc0,
//    errp=0x7fffffffd4e0) at ../qom/object.c:2358
//#5  0x0000555555da0e6f in object_property_set (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", v=0x55555710fb60, errp=0x7fffffffd4e0)
//    at ../qom/object.c:1472
//#6  0x0000555555da593c in object_property_set_qobject (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", value=0x555556ef8ca0, errp=0x7fffffffd4e0)
//    at ../qom/qom-qobject.c:28
//#7  0x0000555555da11f5 in object_property_set_bool (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", value=true, errp=0x7fffffffd4e0)
//    at ../qom/object.c:1541
//#8  0x0000555555d97516 in qdev_realize (dev=0x555557d608f0,
//    bus=0x555557ca2d70, errp=0x7fffffffd4e0) at ../hw/core/qdev.c:292
//#9  0x0000555555b26ca0 in qdev_device_add_from_qdict (opts=0x555557ad3c80,
//    from_json=false, errp=0x7fffffffd4e0) at ../system/qdev-monitor.c:718
//#10 0x0000555555b26d40 in qdev_device_add (opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/qdev-monitor.c:737
//#11 0x0000555555b30f21 in device_init_func (opaque=0x0, opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:1200
//#12 0x0000555555f6dccd in qemu_opts_foreach (
//    list=0x555556d7d6a0 <qemu_device_opts>,
//    func=0x555555b30ef2 <device_init_func>, opaque=0x0,
//    errp=0x555556e83800 <error_fatal>) at ../util/qemu-option.c:1135
//#13 0x0000555555b34b34 in qemu_create_cli_devices () at ../system/vl.c:2637
//#14 0x0000555555b34d6b in qmp_x_exit_preconfig (
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:2706
//#15 0x0000555555b377ea in qemu_init (argc=38, argv=0x7fffffffd988)
//    at ../system/vl.c:3739
//#16 0x0000555555d92c58 in main (argc=38, argv=0x7fffffffd988)
//    at ../system/main.c:47
static void virtio_pci_realize(PCIDevice *pci_dev, Error **errp)
{
    VirtIOPCIProxy *proxy = VIRTIO_PCI(pci_dev);
    VirtioPCIClass *k = VIRTIO_PCI_GET_CLASS(pci_dev);
    ...
    /*
     * virtio pci bar layout used by default.
     * subclasses can re-arrange things if needed.
     *
     *   region 0   --  virtio legacy io bar
     *   region 1   --  msi-x bar
     *   region 2   --  virtio modern io bar (off by default)
     *   region 4+5 --  virtio modern memory (64bit) bar
     *
     */
    proxy->legacy_io_bar_idx  = 0;
    proxy->msix_bar_idx       = 1;
    proxy->modern_io_bar_idx  = 2;
    proxy->modern_mem_bar_idx = 4;

    proxy->common.offset = 0x0;
    proxy->common.size = 0x1000;
    proxy->common.type = VIRTIO_PCI_CAP_COMMON_CFG;

    proxy->isr.offset = 0x1000;
    proxy->isr.size = 0x1000;
    proxy->isr.type = VIRTIO_PCI_CAP_ISR_CFG;

    proxy->device.offset = 0x2000;
    proxy->device.size = 0x1000;
    proxy->device.type = VIRTIO_PCI_CAP_DEVICE_CFG;

    proxy->notify.offset = 0x3000;
    proxy->notify.size = virtio_pci_queue_mem_mult(proxy) * VIRTIO_QUEUE_MAX;
    proxy->notify.type = VIRTIO_PCI_CAP_NOTIFY_CFG;

    proxy->notify_pio.offset = 0x0;
    proxy->notify_pio.size = 0x4;
    proxy->notify_pio.type = VIRTIO_PCI_CAP_NOTIFY_CFG;

    /* subclasses can enforce modern, so do this unconditionally */
    ...
    memory_region_init(&proxy->modern_bar, OBJECT(proxy), "virtio-pci",
                       /* PCI BAR regions must be powers of 2 */
                       pow2ceil(proxy->notify.offset + proxy->notify.size));
    ...
    virtio_pci_bus_new(&proxy->bus, sizeof(proxy->bus), proxy);
    if (k->realize) {
        k->realize(proxy, errp);
    }
}
```

可以看到，其主要工作是确定 BAR 的布局，并随后在真正具体设备实例化 `VirtioPCIClass::realize()` 中完成相关资源的分配。

##### virtio_net_pci_realize

[**virtio_net_pci_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-net-pci.c#L49) 则是整条回调链的最后一环，其逻辑非常简单，即触发真正的 virtio 网卡设备的实例化，如下所示：

```c
//#0  virtio_net_pci_realize (vpci_dev=0x555557d608f0, errp=0x7fffffffd1f0)
//    at ../hw/virtio/virtio-net-pci.c:51
//#1  0x0000555555ae7fed in virtio_pci_realize (pci_dev=0x555557d608f0,
//    errp=0x7fffffffd1f0) at ../hw/virtio/virtio-pci.c:2407
//#2  0x0000555555a1b815 in pci_qdev_realize (qdev=0x555557d608f0,
//    errp=0x7fffffffd2b0) at ../hw/pci/pci.c:2093
//#3  0x0000555555ae83ff in virtio_pci_dc_realize (qdev=0x555557d608f0,
//    errp=0x7fffffffd2b0) at ../hw/virtio/virtio-pci.c:2501
//#4  0x0000555555d97ddc in device_set_realized (obj=0x555557d608f0, value=true,
//    errp=0x7fffffffd4e0) at ../hw/core/qdev.c:510
//#5  0x0000555555da30a8 in property_set_bool (obj=0x555557d608f0,
//    v=0x55555710fb60, name=0x5555561775c9 "realized", opaque=0x555556efcbc0,
//    errp=0x7fffffffd4e0) at ../qom/object.c:2358
//#6  0x0000555555da0e6f in object_property_set (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", v=0x55555710fb60, errp=0x7fffffffd4e0)
//    at ../qom/object.c:1472
//#7  0x0000555555da593c in object_property_set_qobject (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", value=0x555556ef8ca0, errp=0x7fffffffd4e0)
//    at ../qom/qom-qobject.c:28
//#8  0x0000555555da11f5 in object_property_set_bool (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", value=true, errp=0x7fffffffd4e0)
//    at ../qom/object.c:1541
//#9  0x0000555555d97516 in qdev_realize (dev=0x555557d608f0,
//    bus=0x555557ca2d70, errp=0x7fffffffd4e0) at ../hw/core/qdev.c:292
//#10 0x0000555555b26ca0 in qdev_device_add_from_qdict (opts=0x555557ad3c80,
//    from_json=false, errp=0x7fffffffd4e0) at ../system/qdev-monitor.c:718
//#11 0x0000555555b26d40 in qdev_device_add (opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/qdev-monitor.c:737
//#12 0x0000555555b30f21 in device_init_func (opaque=0x0, opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:1200
//#13 0x0000555555f6dccd in qemu_opts_foreach (
//    list=0x555556d7d6a0 <qemu_device_opts>,
//    func=0x555555b30ef2 <device_init_func>, opaque=0x0,
//    errp=0x555556e83800 <error_fatal>) at ../util/qemu-option.c:1135
//#14 0x0000555555b34b34 in qemu_create_cli_devices () at ../system/vl.c:2637
//#15 0x0000555555b34d6b in qmp_x_exit_preconfig (
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:2706
//#16 0x0000555555b377ea in qemu_init (argc=38, argv=0x7fffffffd988)
//    at ../system/vl.c:3739
//#17 0x0000555555d92c58 in main (argc=38, argv=0x7fffffffd988)
//    at ../system/main.c:47
static void virtio_net_pci_realize(VirtIOPCIProxy *vpci_dev, Error **errp)
{
    DeviceState *qdev = DEVICE(vpci_dev);
    VirtIONetPCI *dev = VIRTIO_NET_PCI(vpci_dev);
    DeviceState *vdev = DEVICE(&dev->vdev);
    VirtIONet *net = VIRTIO_NET(vdev);

    if (vpci_dev->nvectors == DEV_NVECTORS_UNSPECIFIED) {
        vpci_dev->nvectors = 2 * MAX(net->nic_conf.peers.queues, 1)
            + 1 /* Config interrupt */
            + 1 /* Control vq */;
    }

    virtio_net_set_netclient_name(&dev->vdev, qdev->id,
                                  object_get_typename(OBJECT(qdev)));
    qdev_realize(vdev, BUS(&vpci_dev->bus), errp);
}
```

可以看到，其主要围绕内嵌的 TYPE_VIRTIO_NET 设备展开，核心就是调用 [**qdev_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/core/qdev.c#L280) 置位 vdev 的 `realized` 属性。于是流程再次进入 **device_set_realized()**，只是这次对象换成了 TYPE_VIRTIO_NET。

#### TYPE_VIRTIO_NET 设备的回调

##### virtio_device_realize

[**virtio_device_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio.c#L3738) 是 TYPE_VIRTIO_DEVICE 注册的 `DeviceClass::realize` 回调，负责完成通用 virtio 设备的实例化，并设置对 guest 可见的接口：其首先通过 `VirtioDeviceClass::realize`（即 `vdc->realize`）将设备自身的实例化交给具体设备完成，随后调用 [**virtio_bus_device_plugged()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-bus.c#L43) 完成总线侧（virtio-pci）的对接与特性设置，最后通过 [**memory_listener_register()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/system/memory.c#L3065) 注册内存监听器，以便在内存布局变化时刷新各 virtqueue 的缓存，如下所示：

```c
//#0  virtio_device_realize (dev=0x555557d68de0, errp=0x7fffffffcf30)
//    at ../hw/virtio/virtio.c:3740
//#1  0x0000555555d97ddc in device_set_realized (obj=0x555557d68de0, value=0x1,
//    errp=0x7fffffffd1d0) at ../hw/core/qdev.c:510
//#2  0x0000555555da30a8 in property_set_bool (obj=0x555557d68de0,
//    v=0x5555571385a0, name=0x5555561775c9 "realized", opaque=0x555556efcbc0,
//    errp=0x7fffffffd1d0) at ../qom/object.c:2358
//#3  0x0000555555da0e6f in object_property_set (obj=0x555557d68de0,
//    name=0x5555561775c9 "realized", v=0x5555571385a0, errp=0x7fffffffd1d0)
//    at ../qom/object.c:1472
//#4  0x0000555555da593c in object_property_set_qobject (obj=0x555557d68de0,
//    name=0x5555561775c9 "realized", value=0x555557d75ba0, errp=0x7fffffffd1d0)
//    at ../qom/qom-qobject.c:28
//#5  0x0000555555da11f5 in object_property_set_bool (obj=0x555557d68de0,
//    name=0x5555561775c9 "realized", value=0x1, errp=0x7fffffffd1d0)
//    at ../qom/object.c:1541
//#6  0x0000555555d97516 in qdev_realize (dev=0x555557d68de0,
//    bus=0x555557d68d60, errp=0x7fffffffd1d0) at ../hw/core/qdev.c:292
//#7  0x0000555555d16544 in virtio_net_pci_realize (vpci_dev=0x555557d608f0,
//    errp=0x7fffffffd1d0) at ../hw/virtio/virtio-net-pci.c:64
//#8  0x0000555555ae7fed in virtio_pci_realize (pci_dev=0x555557d608f0,
//    errp=0x7fffffffd1d0) at ../hw/virtio/virtio-pci.c:2407
//#9  0x0000555555a1b815 in pci_qdev_realize (qdev=0x555557d608f0,
//    errp=0x7fffffffd290) at ../hw/pci/pci.c:2093
//#10 0x0000555555ae83ff in virtio_pci_dc_realize (qdev=0x555557d608f0,
//    errp=0x7fffffffd290) at ../hw/virtio/virtio-pci.c:2501
//#11 0x0000555555d97ddc in device_set_realized (obj=0x555557d608f0, value=0x1,
//    errp=0x7fffffffd4c0) at ../hw/core/qdev.c:510
//#12 0x0000555555da30a8 in property_set_bool (obj=0x555557d608f0,
//    v=0x55555710fb60, name=0x5555561775c9 "realized", opaque=0x555556efcbc0,
//    errp=0x7fffffffd4c0) at ../qom/object.c:2358
//#13 0x0000555555da0e6f in object_property_set (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", v=0x55555710fb60, errp=0x7fffffffd4c0)
//    at ../qom/object.c:1472
//#14 0x0000555555da593c in object_property_set_qobject (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", value=0x555556ef8ca0, errp=0x7fffffffd4c0)
//    at ../qom/qom-qobject.c:28
//#15 0x0000555555da11f5 in object_property_set_bool (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", value=0x1, errp=0x7fffffffd4c0)
//    at ../qom/object.c:1541
//#16 0x0000555555d97516 in qdev_realize (dev=0x555557d608f0,
//    bus=0x555557ca2d70, errp=0x7fffffffd4c0) at ../hw/core/qdev.c:292
//#17 0x0000555555b26ca0 in qdev_device_add_from_qdict (opts=0x555557ad3c80,
//    from_json=0x0, errp=0x7fffffffd4c0) at ../system/qdev-monitor.c:718
//#18 0x0000555555b26d40 in qdev_device_add (opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/qdev-monitor.c:737
//#19 0x0000555555b30f21 in device_init_func (opaque=0x0, opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:1200
//#20 0x0000555555f6dccd in qemu_opts_foreach (
//    list=0x555556d7d6a0 <qemu_device_opts>,
//    func=0x555555b30ef2 <device_init_func>, opaque=0x0,
//    errp=0x555556e83800 <error_fatal>) at ../util/qemu-option.c:1135
//#21 0x0000555555b34b34 in qemu_create_cli_devices () at ../system/vl.c:2637
//#22 0x0000555555b34d6b in qmp_x_exit_preconfig (
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:2706
//#23 0x0000555555b377ea in qemu_init (argc=0x26, argv=0x7fffffffd968)
//    at ../system/vl.c:3739
//#24 0x0000555555d92c58 in main (argc=0x26, argv=0x7fffffffd968)
//    at ../system/main.c:47
//#25 0x00007ffff7b62ca8 in __libc_start_call_main (
//    main=main@entry=0x555555d92c38 <main>, argc=argc@entry=0x26,
//    argv=argv@entry=0x7fffffffd968)
//    at ../sysdeps/nptl/libc_start_call_main.h:58
//#26 0x00007ffff7b62d65 in __libc_start_main_impl (main=0x555555d92c38 <main>,
//    argc=0x26, argv=0x7fffffffd968, init=<optimized out>,
//    fini=<optimized out>, rtld_fini=<optimized out>, stack_end=0x7fffffffd958)
//    at ../csu/libc-start.c:360
//#27 0x000055555584b661 in _start ()
static void virtio_device_realize(DeviceState *dev, Error **errp)
{
    VirtIODevice *vdev = VIRTIO_DEVICE(dev);
    VirtioDeviceClass *vdc = VIRTIO_DEVICE_GET_CLASS(dev);
    ...
    if (vdc->realize != NULL) {
        vdc->realize(dev, &err);
        if (err != NULL) {
            error_propagate(errp, err);
            return;
        }
    }

    virtio_bus_device_plugged(vdev, &err);
    if (err != NULL) {
        error_propagate(errp, err);
        vdc->unrealize(dev);
        return;
    }

    vdev->listener.commit = virtio_memory_listener_commit;
    vdev->listener.name = "virtio";
    memory_listener_register(&vdev->listener, vdev->dma_as);
}
```

其中 `vdc->realize()` 指向 TYPE_VIRTIO_NET 注册的 [**virtio_net_device_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/net/virtio-net.c#L3656)，由它完成网卡设备自身的实例化，详见后文[对应小节](#virtio-net-device-realize)。

完成设备自身的实例化后，则调用 [**virtio_bus_device_plugged()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-bus.c#L43) 完成设备与 virtio 总线（此处为 virtio-pci）之间的对接：其会依次回调 `VirtioBusClass::pre_plugged`、`VirtioDeviceClass::get_features` 和 `VirtioBusClass::device_plugged`，分别完成 PCI 传输层特性的补充、设备特性的合并与裁剪，以及 PCI 配置空间、BAR 等对外接口的设置，如下所示：

```c
static void virtio_pci_bus_class_init(ObjectClass *klass, void *data)
{
    ...
    VirtioBusClass *k = VIRTIO_BUS_CLASS(klass);
    ...
    k->pre_plugged = virtio_pci_pre_plugged;
    k->device_plugged = virtio_pci_device_plugged;
    k->device_unplugged = virtio_pci_device_unplugged;
    k->query_nvectors = virtio_pci_query_nvectors;
    ...
}

static void virtio_net_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    VirtioDeviceClass *vdc = VIRTIO_DEVICE_CLASS(klass);
    ...
    vdc->get_config = virtio_net_get_config;
    vdc->set_config = virtio_net_set_config;
    vdc->get_features = virtio_net_get_features;
    vdc->set_features = virtio_net_set_features;
    vdc->bad_features = virtio_net_bad_features;
    vdc->reset = virtio_net_reset;
    vdc->queue_reset = virtio_net_queue_reset;
    vdc->queue_enable = virtio_net_queue_enable;
    vdc->set_status = virtio_net_set_status;
    vdc->guest_notifier_mask = virtio_net_guest_notifier_mask;
    vdc->guest_notifier_pending = virtio_net_guest_notifier_pending;
    vdc->legacy_features |= (0x1 << VIRTIO_NET_F_GSO);
    ...
}

void virtio_bus_device_plugged(VirtIODevice *vdev, Error **errp)
{
    VirtioBusClass *klass = VIRTIO_BUS_GET_CLASS(bus);
    VirtioDeviceClass *vdc = VIRTIO_DEVICE_GET_CLASS(vdev);
    ...
    if (klass->pre_plugged != NULL) {
        klass->pre_plugged(qbus->parent, &local_err);
        if (local_err) {
            error_propagate(errp, local_err);
            return;
        }
    }

    /* Get the features of the plugged device. */
    assert(vdc->get_features != NULL);
    vdev->host_features = vdc->get_features(vdev, vdev->host_features,
                                            &local_err);
    if (local_err) {
        error_propagate(errp, local_err);
        return;
    }

    if (klass->device_plugged != NULL) {
        klass->device_plugged(qbus->parent, &local_err);
    }
    if (local_err) {
        error_propagate(errp, local_err);
        return;
    }

    vdev->dma_as = &address_space_memory;
    ...
}
```

可以看到，`virtio_bus_device_plugged()` 首先调用 `klass->pre_plugged()`，即 [**virtio_pci_pre_plugged()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-pci.c#L2076)，为 `vdev->host_features` 补充 PCI 传输层相关的特性（例如 modern 模式下的 `VIRTIO_F_VERSION_1` 以及 `VIRTIO_F_BAD_FEATURE`）；随后调用 `vdc->get_features()`，即 [**virtio_net_get_features()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/net/virtio-net.c#L790)，将 `vdev->host_features`（TYPE_VIRTIO_DEVICE 层的通用特性及命令行覆盖）与 `n->host_features`（TYPE_VIRTIO_NET 层的特性属性，以及 [**virtio_net_device_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/net/virtio-net.c#L3656) 中按配置追加的特性位）合并，并结合后端 peer 的能力进行裁剪，最终结果写回 `vdev->host_features` 暴露给 guest，如下所示：

```c
//#0  virtio_net_get_features (vdev=0x555557d68de0, features=0x179000000,
//    errp=0x7fffffffce88) at ../hw/net/virtio-net.c:797
//#1  0x0000555555ae1000 in virtio_bus_device_plugged (vdev=0x555557d68de0,
//    errp=0x7fffffffcee8) at ../hw/virtio/virtio-bus.c:66
//#2  0x0000555555d063cc in virtio_device_realize (dev=0x555557d68de0,
//    errp=0x7fffffffcf30) at ../hw/virtio/virtio.c:3755
//#3  0x0000555555d97ddc in device_set_realized (obj=0x555557d68de0, value=0x1,
//    errp=0x7fffffffd1d0) at ../hw/core/qdev.c:510
//#4  0x0000555555da30a8 in property_set_bool (obj=0x555557d68de0,
//    v=0x5555571385a0, name=0x5555561775c9 "realized", opaque=0x555556efcbc0,
//    errp=0x7fffffffd1d0) at ../qom/object.c:2358
//#5  0x0000555555da0e6f in object_property_set (obj=0x555557d68de0,
//    name=0x5555561775c9 "realized", v=0x5555571385a0, errp=0x7fffffffd1d0)
//    at ../qom/object.c:1472
//#6  0x0000555555da593c in object_property_set_qobject (obj=0x555557d68de0,
//    name=0x5555561775c9 "realized", value=0x555557d75ba0, errp=0x7fffffffd1d0)
//    at ../qom/qom-qobject.c:28
//#7  0x0000555555da11f5 in object_property_set_bool (obj=0x555557d68de0,
//    name=0x5555561775c9 "realized", value=0x1, errp=0x7fffffffd1d0)
//    at ../qom/object.c:1541
//#8  0x0000555555d97516 in qdev_realize (dev=0x555557d68de0,
//    bus=0x555557d68d60, errp=0x7fffffffd1d0) at ../hw/core/qdev.c:292
//#9  0x0000555555d16544 in virtio_net_pci_realize (vpci_dev=0x555557d608f0,
//    errp=0x7fffffffd1d0) at ../hw/virtio/virtio-net-pci.c:64
//#10 0x0000555555ae7fed in virtio_pci_realize (pci_dev=0x555557d608f0,
//    errp=0x7fffffffd1d0) at ../hw/virtio/virtio-pci.c:2407
//#11 0x0000555555a1b815 in pci_qdev_realize (qdev=0x555557d608f0,
//    errp=0x7fffffffd290) at ../hw/pci/pci.c:2093
//#12 0x0000555555ae83ff in virtio_pci_dc_realize (qdev=0x555557d608f0,
//    errp=0x7fffffffd290) at ../hw/virtio/virtio-pci.c:2501
//#13 0x0000555555d97ddc in device_set_realized (obj=0x555557d608f0, value=0x1,
//    errp=0x7fffffffd4c0) at ../hw/core/qdev.c:510
//#14 0x0000555555da30a8 in property_set_bool (obj=0x555557d608f0,
//    v=0x55555710fb60, name=0x5555561775c9 "realized", opaque=0x555556efcbc0,
//    errp=0x7fffffffd4c0) at ../qom/object.c:2358
//#15 0x0000555555da0e6f in object_property_set (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", v=0x55555710fb60, errp=0x7fffffffd4c0)
//    at ../qom/object.c:1472
//#16 0x0000555555da593c in object_property_set_qobject (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", value=0x555556ef8ca0, errp=0x7fffffffd4c0)
//    at ../qom/qom-qobject.c:28
//#17 0x0000555555da11f5 in object_property_set_bool (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", value=0x1, errp=0x7fffffffd4c0)
//    at ../qom/object.c:1541
//#18 0x0000555555d97516 in qdev_realize (dev=0x555557d608f0,
//    bus=0x555557ca2d70, errp=0x7fffffffd4c0) at ../hw/core/qdev.c:292
//#19 0x0000555555b26ca0 in qdev_device_add_from_qdict (opts=0x555557ad3c80,
//    from_json=0x0, errp=0x7fffffffd4c0) at ../system/qdev-monitor.c:718
//#20 0x0000555555b26d40 in qdev_device_add (opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/qdev-monitor.c:737
//#21 0x0000555555b30f21 in device_init_func (opaque=0x0, opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:1200
//#22 0x0000555555f6dccd in qemu_opts_foreach (
//    list=0x555556d7d6a0 <qemu_device_opts>,
//    func=0x555555b30ef2 <device_init_func>, opaque=0x0,
//    errp=0x555556e83800 <error_fatal>) at ../util/qemu-option.c:1135
//#23 0x0000555555b34b34 in qemu_create_cli_devices () at ../system/vl.c:2637
//#24 0x0000555555b34d6b in qmp_x_exit_preconfig (
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:2706
//#25 0x0000555555b377ea in qemu_init (argc=0x26, argv=0x7fffffffd968)
//    at ../system/vl.c:3739
//#26 0x0000555555d92c58 in main (argc=0x26, argv=0x7fffffffd968)
//    at ../system/main.c:47
//#27 0x00007ffff7b62ca8 in __libc_start_call_main (
//    main=main@entry=0x555555d92c38 <main>, argc=argc@entry=0x26,
//    argv=argv@entry=0x7fffffffd968)
//    at ../sysdeps/nptl/libc_start_call_main.h:58
//#28 0x00007ffff7b62d65 in __libc_start_main_impl (main=0x555555d92c38 <main>,
//    argc=0x26, argv=0x7fffffffd968, init=<optimized out>,
//    fini=<optimized out>, rtld_fini=<optimized out>, stack_end=0x7fffffffd958)
//    at ../csu/libc-start.c:360
//#29 0x000055555584b661 in _start ()
static uint64_t virtio_net_get_features(VirtIODevice *vdev, uint64_t features,
                                        Error **errp)
{
    VirtIONet *n = VIRTIO_NET(vdev);
    NetClientState *nc = qemu_get_queue(n->nic);

    /* Firstly sync all virtio-net possible supported features */
    features |= n->host_features;

    virtio_add_feature(&features, VIRTIO_NET_F_MAC);

    if (!peer_has_vnet_hdr(n)) {
        virtio_clear_feature(&features, VIRTIO_NET_F_CSUM);
        virtio_clear_feature(&features, VIRTIO_NET_F_HOST_TSO4);
        virtio_clear_feature(&features, VIRTIO_NET_F_HOST_TSO6);
        virtio_clear_feature(&features, VIRTIO_NET_F_HOST_ECN);

        virtio_clear_feature(&features, VIRTIO_NET_F_GUEST_CSUM);
        virtio_clear_feature(&features, VIRTIO_NET_F_GUEST_TSO4);
        virtio_clear_feature(&features, VIRTIO_NET_F_GUEST_TSO6);
        virtio_clear_feature(&features, VIRTIO_NET_F_GUEST_ECN);

        virtio_clear_feature(&features, VIRTIO_NET_F_HOST_USO);
        virtio_clear_feature(&features, VIRTIO_NET_F_GUEST_USO4);
        virtio_clear_feature(&features, VIRTIO_NET_F_GUEST_USO6);

        virtio_clear_feature(&features, VIRTIO_NET_F_HASH_REPORT);
    }

    if (!peer_has_vnet_hdr(n) || !peer_has_ufo(n)) {
        virtio_clear_feature(&features, VIRTIO_NET_F_GUEST_UFO);
        virtio_clear_feature(&features, VIRTIO_NET_F_HOST_UFO);
    }

    if (!peer_has_uso(n)) {
        virtio_clear_feature(&features, VIRTIO_NET_F_HOST_USO);
        virtio_clear_feature(&features, VIRTIO_NET_F_GUEST_USO4);
        virtio_clear_feature(&features, VIRTIO_NET_F_GUEST_USO6);
    }

    if (!get_vhost_net(nc->peer)) {
        return features;
    }
    ...
}
```

最后，则是调用 `VirtioBusClass::device_plugged`，即 [**virtio_pci_device_plugged()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-pci.c#L2089)，完成 virtio-pci 设备对 guest 可见的 PCI 配置空间字段（class code、vendor/device id、subsystem id 等）、modern/legacy BAR 与 capability、MSI-X 中断以及配置空间读写回调等的设置，如下所示：

```c
//#0  virtio_pci_device_plugged (d=0x555557d608f0, errp=0x7fffffffce88)
//    at ../hw/virtio/virtio-pci.c:2091
//#1  0x0000555555ae105b in virtio_bus_device_plugged (vdev=0x555557d68de0,
//    errp=0x7fffffffcee8) at ../hw/virtio/virtio-bus.c:74
//#2  0x0000555555d063cc in virtio_device_realize (dev=0x555557d68de0,
//    errp=0x7fffffffcf30) at ../hw/virtio/virtio.c:3755
//#3  0x0000555555d97ddc in device_set_realized (obj=0x555557d68de0, value=0x1,
//    errp=0x7fffffffd1d0) at ../hw/core/qdev.c:510
//#4  0x0000555555da30a8 in property_set_bool (obj=0x555557d68de0,
//    v=0x5555571385a0, name=0x5555561775c9 "realized", opaque=0x555556efcbc0,
//    errp=0x7fffffffd1d0) at ../qom/object.c:2358
//#5  0x0000555555da0e6f in object_property_set (obj=0x555557d68de0,
//    name=0x5555561775c9 "realized", v=0x5555571385a0, errp=0x7fffffffd1d0)
//    at ../qom/object.c:1472
//#6  0x0000555555da593c in object_property_set_qobject (obj=0x555557d68de0,
//    name=0x5555561775c9 "realized", value=0x555557d75ba0, errp=0x7fffffffd1d0)
//    at ../qom/qom-qobject.c:28
//#7  0x0000555555da11f5 in object_property_set_bool (obj=0x555557d68de0,
//    name=0x5555561775c9 "realized", value=0x1, errp=0x7fffffffd1d0)
//    at ../qom/object.c:1541
//#8  0x0000555555d97516 in qdev_realize (dev=0x555557d68de0,
//    bus=0x555557d68d60, errp=0x7fffffffd1d0) at ../hw/core/qdev.c:292
//#9  0x0000555555d16544 in virtio_net_pci_realize (vpci_dev=0x555557d608f0,
//    errp=0x7fffffffd1d0) at ../hw/virtio/virtio-net-pci.c:64
//#10 0x0000555555ae7fed in virtio_pci_realize (pci_dev=0x555557d608f0,
//    errp=0x7fffffffd1d0) at ../hw/virtio/virtio-pci.c:2407
//#11 0x0000555555a1b815 in pci_qdev_realize (qdev=0x555557d608f0,
//    errp=0x7fffffffd290) at ../hw/pci/pci.c:2093
//#12 0x0000555555ae83ff in virtio_pci_dc_realize (qdev=0x555557d608f0,
//    errp=0x7fffffffd290) at ../hw/virtio/virtio-pci.c:2501
//#13 0x0000555555d97ddc in device_set_realized (obj=0x555557d608f0, value=0x1,
//    errp=0x7fffffffd4c0) at ../hw/core/qdev.c:510
//#14 0x0000555555da30a8 in property_set_bool (obj=0x555557d608f0,
//    v=0x55555710fb60, name=0x5555561775c9 "realized", opaque=0x555556efcbc0,
//    errp=0x7fffffffd4c0) at ../qom/object.c:2358
//#15 0x0000555555da0e6f in object_property_set (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", v=0x55555710fb60, errp=0x7fffffffd4c0)
//    at ../qom/object.c:1472
//#16 0x0000555555da593c in object_property_set_qobject (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", value=0x555556ef8ca0, errp=0x7fffffffd4c0)
//    at ../qom/qom-qobject.c:28
//#17 0x0000555555da11f5 in object_property_set_bool (obj=0x555557d608f0,
//    name=0x5555561775c9 "realized", value=0x1, errp=0x7fffffffd4c0)
//    at ../qom/object.c:1541
//#18 0x0000555555d97516 in qdev_realize (dev=0x555557d608f0,
//    bus=0x555557ca2d70, errp=0x7fffffffd4c0) at ../hw/core/qdev.c:292
//#19 0x0000555555b26ca0 in qdev_device_add_from_qdict (opts=0x555557ad3c80,
//    from_json=0x0, errp=0x7fffffffd4c0) at ../system/qdev-monitor.c:718
//#20 0x0000555555b26d40 in qdev_device_add (opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/qdev-monitor.c:737
//#21 0x0000555555b30f21 in device_init_func (opaque=0x0, opts=0x555556ef91b0,
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:1200
//#22 0x0000555555f6dccd in qemu_opts_foreach (
//    list=0x555556d7d6a0 <qemu_device_opts>,
//    func=0x555555b30ef2 <device_init_func>, opaque=0x0,
//    errp=0x555556e83800 <error_fatal>) at ../util/qemu-option.c:1135
//#23 0x0000555555b34b34 in qemu_create_cli_devices () at ../system/vl.c:2637
//#24 0x0000555555b34d6b in qmp_x_exit_preconfig (
//    errp=0x555556e83800 <error_fatal>) at ../system/vl.c:2706
//#25 0x0000555555b377ea in qemu_init (argc=0x26, argv=0x7fffffffd968)
//    at ../system/vl.c:3739
//#26 0x0000555555d92c58 in main (argc=0x26, argv=0x7fffffffd968)
//    at ../system/main.c:47
//#27 0x00007ffff7b62ca8 in __libc_start_call_main (
//    main=main@entry=0x555555d92c38 <main>, argc=argc@entry=0x26,
//    argv=argv@entry=0x7fffffffd968)
//    at ../sysdeps/nptl/libc_start_call_main.h:58
//#28 0x00007ffff7b62d65 in __libc_start_main_impl (main=0x555555d92c38 <main>,
//    argc=0x26, argv=0x7fffffffd968, init=<optimized out>,
//    fini=<optimized out>, rtld_fini=<optimized out>, stack_end=0x7fffffffd958)
//    at ../csu/libc-start.c:360
//#29 0x000055555584b661 in _start ()
static void virtio_pci_device_plugged(DeviceState *d, Error **errp)
{
    VirtIOPCIProxy *proxy = VIRTIO_PCI(d);
    VirtioBusState *bus = &proxy->bus;
    bool legacy = virtio_pci_legacy(proxy);
    bool modern;
    bool modern_pio = proxy->flags & VIRTIO_PCI_FLAG_MODERN_PIO_NOTIFY;
    uint8_t *config;
    uint32_t size;
    VirtIODevice *vdev = virtio_bus_get_device(bus);
    ...
    modern = virtio_pci_modern(proxy);

    config = proxy->pci_dev.config;
    if (proxy->class_code) {
        pci_config_set_class(config, proxy->class_code);
    }

    if (legacy) {
        if (!virtio_legacy_allowed(vdev)) {
            /*
             * To avoid migration issues, we allow legacy mode when legacy
             * check is disabled in the old machine types (< 5.1).
             */
            if (virtio_legacy_check_disabled(vdev)) {
                warn_report("device is modern-only, but for backward "
                            "compatibility legacy is allowed");
            } else {
                error_setg(errp,
                           "device is modern-only, use disable-legacy=on");
                return;
            }
        }
        if (virtio_host_has_feature(vdev, VIRTIO_F_IOMMU_PLATFORM)) {
            error_setg(errp, "VIRTIO_F_IOMMU_PLATFORM was supported by"
                       " neither legacy nor transitional device");
            return;
        }
        /*
         * Legacy and transitional devices use specific subsystem IDs.
         * Note that the subsystem vendor ID (config + PCI_SUBSYSTEM_VENDOR_ID)
         * is set to PCI_SUBVENDOR_ID_REDHAT_QUMRANET by default.
         */
        pci_set_word(config + PCI_SUBSYSTEM_ID, virtio_bus_get_vdev_id(bus));
        if (proxy->trans_devid) {
            pci_config_set_device_id(config, proxy->trans_devid);
        }
    } else {
        /* pure virtio-1.0 */
        pci_set_word(config + PCI_VENDOR_ID,
                     PCI_VENDOR_ID_REDHAT_QUMRANET);
        pci_set_word(config + PCI_DEVICE_ID,
                     PCI_DEVICE_ID_VIRTIO_10_BASE + virtio_bus_get_vdev_id(bus));
        pci_config_set_revision(config, 1);
    }
    config[PCI_INTERRUPT_PIN] = 1;


    if (modern) {
        struct virtio_pci_cap cap = {
            .cap_len = sizeof cap,
        };
        struct virtio_pci_notify_cap notify = {
            .cap.cap_len = sizeof notify,
            .notify_off_multiplier =
                cpu_to_le32(virtio_pci_queue_mem_mult(proxy)),
        };
        struct virtio_pci_cfg_cap cfg = {
            .cap.cap_len = sizeof cfg,
            .cap.cfg_type = VIRTIO_PCI_CAP_PCI_CFG,
        };
        struct virtio_pci_notify_cap notify_pio = {
            .cap.cap_len = sizeof notify,
            .notify_off_multiplier = cpu_to_le32(0x0),
        };

        struct virtio_pci_cfg_cap *cfg_mask;

        virtio_pci_modern_regions_init(proxy, vdev->name);

        virtio_pci_modern_mem_region_map(proxy, &proxy->common, &cap);
        virtio_pci_modern_mem_region_map(proxy, &proxy->isr, &cap);
        virtio_pci_modern_mem_region_map(proxy, &proxy->device, &cap);
        virtio_pci_modern_mem_region_map(proxy, &proxy->notify, &notify.cap);
        if (proxy->flags & VIRTIO_PCI_FLAG_VDPA) {
            memory_region_add_subregion(&proxy->modern_bar,
                                        proxy->lm.offset, &proxy->lm.mr);
        }

        if (modern_pio) {
            memory_region_init(&proxy->io_bar, OBJECT(proxy),
                               "virtio-pci-io", 0x4);

            pci_register_bar(&proxy->pci_dev, proxy->modern_io_bar_idx,
                             PCI_BASE_ADDRESS_SPACE_IO, &proxy->io_bar);

            virtio_pci_modern_io_region_map(proxy, &proxy->notify_pio,
                                            &notify_pio.cap);
        }

        pci_register_bar(&proxy->pci_dev, proxy->modern_mem_bar_idx,
                         PCI_BASE_ADDRESS_SPACE_MEMORY |
                         PCI_BASE_ADDRESS_MEM_PREFETCH |
                         PCI_BASE_ADDRESS_MEM_TYPE_64,
                         &proxy->modern_bar);

        proxy->config_cap = virtio_pci_add_mem_cap(proxy, &cfg.cap);
        cfg_mask = (void *)(proxy->pci_dev.wmask + proxy->config_cap);
        pci_set_byte(&cfg_mask->cap.bar, ~0x0);
        pci_set_long((uint8_t *)&cfg_mask->cap.offset, ~0x0);
        pci_set_long((uint8_t *)&cfg_mask->cap.length, ~0x0);
        pci_set_long(cfg_mask->pci_cfg_data, ~0x0);
    }

    if (proxy->nvectors) {
        int err = msix_init_exclusive_bar(&proxy->pci_dev, proxy->nvectors,
                                          proxy->msix_bar_idx, NULL);
        if (err) {
            /* Notice when a system that supports MSIx can't initialize it */
            if (err != -ENOTSUP) {
                warn_report("unable to init msix vectors to %" PRIu32,
                            proxy->nvectors);
            }
            proxy->nvectors = 0;
        }
    }

    proxy->pci_dev.config_write = virtio_write_config;
    proxy->pci_dev.config_read = virtio_read_config;

    if (legacy) {
        size = VIRTIO_PCI_REGION_SIZE(&proxy->pci_dev)
            + virtio_bus_get_vdev_config_len(bus);
        size = pow2ceil(size);

        memory_region_init_io(&proxy->bar, OBJECT(proxy),
                              &virtio_pci_config_ops,
                              proxy, "virtio-pci", size);

        pci_register_bar(&proxy->pci_dev, proxy->legacy_io_bar_idx,
                         PCI_BASE_ADDRESS_SPACE_IO, &proxy->bar);
    }
}
```

##### virtio_net_device_realize

[**virtio_net_device_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/net/virtio-net.c#L3656) 是 TYPE_VIRTIO_NET 注册的 `VirtioDeviceClass::realize` 回调，负责完成具体 virtio 网卡设备的实例化：根据命令行配置补充 host 侧特性位、确定配置空间大小并初始化 virtio 核心数据结构、计算并创建数据面与控制面的 virtqueue，最后创建前端 `NetClientState` 并完成后端的关联，如下所示：

```c
static void virtio_net_device_realize(DeviceState *dev, Error **errp)
{
    VirtIODevice *vdev = VIRTIO_DEVICE(dev);
    VirtIONet *n = VIRTIO_NET(dev);
    NetClientState *nc;
    int i;

    if (n->net_conf.mtu) {
        n->host_features |= (1ULL << VIRTIO_NET_F_MTU);
    }

    if (n->net_conf.duplex_str) {
        if (strncmp(n->net_conf.duplex_str, "half", 5) == 0) {
            n->net_conf.duplex = DUPLEX_HALF;
        } else if (strncmp(n->net_conf.duplex_str, "full", 5) == 0) {
            n->net_conf.duplex = DUPLEX_FULL;
        } else {
            error_setg(errp, "'duplex' must be 'half' or 'full'");
            return;
        }
        n->host_features |= (1ULL << VIRTIO_NET_F_SPEED_DUPLEX);
    } else {
        n->net_conf.duplex = DUPLEX_UNKNOWN;
    }

    if (n->net_conf.speed < SPEED_UNKNOWN) {
        error_setg(errp, "'speed' must be between 0 and INT_MAX");
        return;
    }
    if (n->net_conf.speed >= 0) {
        n->host_features |= (1ULL << VIRTIO_NET_F_SPEED_DUPLEX);
    }
    ...
    virtio_net_set_config_size(n, n->host_features);
    virtio_init(vdev, VIRTIO_ID_NET, n->config_size);
    ...
    n->max_ncs = MAX(n->nic_conf.peers.queues, 1);

    /*
     * Figure out the datapath queue pairs since the backend could
     * provide control queue via peers as well.
     */
    if (n->nic_conf.peers.queues) {
        for (i = 0; i < n->max_ncs; i++) {
            if (n->nic_conf.peers.ncs[i]->is_datapath) {
                ++n->max_queue_pairs;
            }
        }
    }
    n->max_queue_pairs = MAX(n->max_queue_pairs, 1);

    if (n->max_queue_pairs * 2 + 1 > VIRTIO_QUEUE_MAX) {
        error_setg(errp, "Invalid number of queue pairs (= %" PRIu32 "), "
                   "must be a positive integer less than %d.",
                   n->max_queue_pairs, (VIRTIO_QUEUE_MAX - 1) / 2);
        virtio_cleanup(vdev);
        return;
    }
    n->vqs = g_new0(VirtIONetQueue, n->max_queue_pairs);
    n->curr_queue_pairs = 1;
    n->tx_timeout = n->net_conf.txtimer;

    if (n->net_conf.tx && strcmp(n->net_conf.tx, "timer")
                       && strcmp(n->net_conf.tx, "bh")) {
        warn_report("virtio-net: "
                    "Unknown option tx=%s, valid options: \"timer\" \"bh\"",
                    n->net_conf.tx);
        error_printf("Defaulting to \"bh\"");
    }

    n->net_conf.tx_queue_size = MIN(virtio_net_max_tx_queue_size(n),
                                    n->net_conf.tx_queue_size);

    for (i = 0; i < n->max_queue_pairs; i++) {
        virtio_net_add_queue(n, i);
    }

    n->ctrl_vq = virtio_add_queue(vdev, 64, virtio_net_handle_ctrl);
    ...
    /*
     * Happen when virtio_net_set_netclient_name has been called.
     */
    n->nic = qemu_new_nic(&net_virtio_info, &n->nic_conf,
                              n->netclient_type, n->netclient_name,
                              &dev->mem_reentrancy_guard, n);
    ...
}
```

可以看到，其核心流程大致分为以下几个阶段：

1. **设置 host 特性并确定配置空间大小**：根据命令行配置（如 `mtu`、`duplex`、`speed`、failover 等）在 `n->host_features` 中补充对应的特性位，再由 [**virtio_net_set_config_size()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/net/virtio-net.c#L3492) 依据这些特性计算 `struct virtio_net_config` 所需的配置空间大小。这些特性稍后会在 [**virtio_net_get_features()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/net/virtio-net.c#L790) 中与 TYPE_VIRTIO_DEVICE 层的特性合并，并最终暴露给 guest。
2. **初始化 virtio 核心数据结构**：调用 [**virtio_init()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio.c#L3217) 设置设备 ID（`VIRTIO_ID_NET`）与配置空间大小、分配 `VirtQueue` 数组等 virtio 通用数据结构。
3. **计算并创建 virtqueue**：根据后端提供的队列数量及其是否属于数据面计算 `max_queue_pairs`，为每一对队列调用 [**virtio_net_add_queue()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/net/virtio-net.c#L2988) 创建 rx/tx 两个数据面 virtqueue，再通过 [**virtio_add_queue()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio.c#L2319) 创建控制队列 `ctrl_vq`，其输出回调为 `virtio_net_handle_ctrl`。
4. **关联前后端**：最后调用 [**qemu_new_nic()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/net/net.c#L323) 创建前端网卡对象 `NICState` 及其 `NetClientState` 数组，并按照 `n->nic_conf.peers` 与后端节点互设 `peer`，至此前后端完成关联。

至此，从命令行参数解析到 `virtio-net-pci` 设备实例化的完整链路已经梳理完毕：命令行参数与 QMP 请求经 visitor 解析为 **struct Netdev** 后创建后端节点；前端设备经 QOM 的 `instance_init` 与属性解析逐步构建，并在属性解析中完成后端关联；最终 `device_set_realized()` 沿类型链逐层回调到 [**virtio_net_device_realize()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/net/virtio-net.c#L3656)，完成 virtqueue 创建与前后端绑定。此后 guest 驱动即可通过 virtqueue 收发报文，由[数据结构](#数据结构)一节提到的 `receive`/`receive_iov` 回调在前后端之间投递数据。

# 设备使能过程

[上一节](#启动过程)已经完成了设备资源的分配和启动。从 QEMU 的角度看，`virtio-net-pci` 设备都已经就绪，但 guest 尚未介入。本节说明 guest 如何接管这份模型。guest 看到的设备首先是一个 PCI function，随后才是一个 virtio 设备：PCI 部分负责枚举并映射 BAR，virtio 部分再按规范推进 `device_status`。

PCI 使能由 guest 内核完成。启动后内核枚举 `virtio-net-pci`，读取配置空间并探测 BAR 容量，再为尚未分配的 BAR 选择地址写回配置空间。此时 `PCI_COMMAND` 的 MEM 解码通常仍关闭，驱动 [**virtio_pci_probe()**](https://elixir.bootlin.com/linux/v6.9-rc2/source/drivers/virtio/virtio_pci_common.c#L555) 调用 [**pci_enable_device()**](https://elixir.bootlin.com/linux/v6.9-rc2/source/drivers/pci/pci.c#L2152) 打开设备后，QEMU 才把 BAR 对应的 `MemoryRegion` 映射进 guest 地址空间，并在 [**virtio_pci_probe()**](https://elixir.bootlin.com/linux/v6.9-rc2/source/drivers/virtio/virtio_pci_common.c#L555) 继续 modern 探测，在 [**vp_modern_probe()**](https://elixir.bootlin.com/linux/v6.9-rc2/source/drivers/virtio/virtio_pci_modern_dev.c#L223) 解析 PCI capability，把 common、isr、notify、device 等区域映射进来，从而 guest 可以访问 virtio 寄存器，细节见 {% post_link qemu的PCI设备 %}。

随后基于 [virtio 1.4 §3.1.1](https://docs.oasis-open.org/virtio/virtio/v1.4/virtio-v1.4.html#x1-1560001)，在 [**register_virtio_device()**](https://elixir.bootlin.com/linux/v6.9-rc2/source/drivers/virtio/virtio.c#L430) 复位设备并开始 virtio 使能，整体流程如下：

![virtio-net-pci 设备使能流程](设备使能流程.svg)

## 设备复位

virtio 规范要求驱动在初始化开始时复位设备。Linux 把这一步放在 [**register_virtio_device()**](https://elixir.bootlin.com/linux/v6.9-rc2/source/drivers/virtio/virtio.c#L430) 中：先 [**virtio_reset_device()**](https://elixir.bootlin.com/linux/v6.9-rc2/source/drivers/virtio/virtio.c#L220)，再写入 `ACKNOWLEDGE`，最后 `device_add()` 触发总线 probe。

```c
//#0  register_virtio_device (dev=dev@entry=0xffff8880042c9800) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio.c:432
//#1  0xffffffff81695910 in virtio_pci_probe (pci_dev=0xffff888003b5e000, id=<optimized out>) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio_pci_common.c:595
//#2  0xffffffff8160641d in local_pci_probe (_ddi=_ddi@entry=0xffffc90000017d28) at /home/hawk/Desktop/mqemu/kernel/drivers/pci/pci-driver.c:324
//#3  0xffffffff81606e89 in pci_call_probe (drv=<optimized out>, dev=0xffff888003b5e000, id=<optimized out>) at /home/hawk/Desktop/mqemu/kernel/drivers/pci/pci-driver.c:392
//#4  __pci_device_probe (drv=<optimized out>, pci_dev=0xffff888003b5e000) at /home/hawk/Desktop/mqemu/kernel/drivers/pci/pci-driver.c:417
//#5  pci_device_probe (dev=0xffff888003b5e0c0) at /home/hawk/Desktop/mqemu/kernel/drivers/pci/pci-driver.c:451
//#6  0xffffffff81932472 in call_driver_probe (dev=0xffff888003b5e0c0, drv=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:578
//#7  really_probe (dev=dev@entry=0xffff888003b5e0c0, drv=drv@entry=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:656
//#8  0xffffffff8193268e in __driver_probe_device (drv=drv@entry=0xffffffff82be1ac8 <virtio_pci_driver+104>, dev=dev@entry=0xffff888003b5e0c0) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:798
//#9  0xffffffff8193272a in driver_probe_device (drv=drv@entry=0xffffffff82be1ac8 <virtio_pci_driver+104>, dev=dev@entry=0xffff888003b5e0c0) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:828
//#10 0xffffffff819329b3 in __driver_attach (dev=0xffff888003b5e0c0, data=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1214
//#11 __driver_attach (dev=0xffff888003b5e0c0, data=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1154
//#12 0xffffffff8193020a in bus_for_each_dev (bus=<optimized out>, start=start@entry=0x0 <fixed_percpu_data>, data=data@entry=0xffffffff82be1ac8 <virtio_pci_driver+104>, fn=fn@entry=0xffffffff81932930 <__driver_attach at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1155>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/bus.c:368
//#13 0xffffffff81931f19 in driver_attach (drv=drv@entry=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1231
//#14 0xffffffff81931637 in bus_add_driver (drv=drv@entry=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/bus.c:673
//#15 0xffffffff81933a9d in driver_register (drv=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/driver.c:246
//#16 0xffffffff810019e6 in do_one_initcall (fn=0xffffffff832f2420 <virtio_pci_driver_init at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio_pci_common.c:691>) at /home/hawk/Desktop/mqemu/kernel/init/main.c:1238
//#17 0xffffffff832aa0ae in do_initcall_level (level=6, command_line=0xffff888003a593c0 "rdinit") at /home/hawk/Desktop/mqemu/kernel/init/main.c:1300
//#18 do_initcalls () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1316
//#19 do_basic_setup () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1335
//#20 kernel_init_freeable () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1548
//#21 0xffffffff81fddbd5 in kernel_init (unused=<optimized out>) at /home/hawk/Desktop/mqemu/kernel/init/main.c:1437
//#22 0xffffffff810bb27f in ret_from_fork (prev=<optimized out>, regs=0xffffc90000017f58, fn=0xffffffff81fddbc0 <kernel_init at /home/hawk/Desktop/mqemu/kernel/init/main.c:1429>, fn_arg=0x0 <fixed_percpu_data>) at /home/hawk/Desktop/mqemu/kernel/arch/x86/kernel/process.c:147
//#23 0xffffffff810022fa in ret_from_fork_asm () at /home/hawk/Desktop/mqemu/kernel/arch/x86/entry/entry_64.S:243
//#24 0x0000000000000000 in ?? ()
int register_virtio_device(struct virtio_device *dev)
{
    ...
    /* We always start by resetting the device, in case a previous
     * driver messed it up.  This also tests that code path a little. */
    virtio_reset_device(dev);

    /* Acknowledge that we've seen the device. */
    virtio_add_status(dev, VIRTIO_CONFIG_S_ACKNOWLEDGE);

    /*
     * device_add() causes the bus infrastructure to look for a matching
     * driver.
     */
    err = device_add(&dev->dev);
    ...
}
```

modern virtio-pci 的复位实现是 [**vp_reset()**](https://elixir.bootlin.com/linux/v6.9-rc2/source/drivers/virtio/virtio_pci_modern.c#L391)。它向 common 配置区的 `device_status` 写入 0，并循环读回，直到读到 0 才继续：

```c
//#0  vp_reset (vdev=0xffff8880042c9800) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio_pci_modern.c:392
//#1  0xffffffff8168ef66 in virtio_reset_device (dev=0xffff8880042c9800) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio.c:233
//#2  register_virtio_device (dev=dev@entry=0xffff8880042c9800) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio.c:461
//#3  0xffffffff81695910 in virtio_pci_probe (pci_dev=0xffff888003b5e000, id=<optimized out>) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio_pci_common.c:595
//#4  0xffffffff8160641d in local_pci_probe (_ddi=_ddi@entry=0xffffc90000017d28) at /home/hawk/Desktop/mqemu/kernel/drivers/pci/pci-driver.c:324
//#5  0xffffffff81606e89 in pci_call_probe (drv=<optimized out>, dev=0xffff888003b5e000, id=<optimized out>) at /home/hawk/Desktop/mqemu/kernel/drivers/pci/pci-driver.c:392
//#6  __pci_device_probe (drv=<optimized out>, pci_dev=0xffff888003b5e000) at /home/hawk/Desktop/mqemu/kernel/drivers/pci/pci-driver.c:417
//#7  pci_device_probe (dev=0xffff888003b5e0c0) at /home/hawk/Desktop/mqemu/kernel/drivers/pci/pci-driver.c:451
//#8  0xffffffff81932472 in call_driver_probe (dev=0xffff888003b5e0c0, drv=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:578
//#9  really_probe (dev=dev@entry=0xffff888003b5e0c0, drv=drv@entry=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:656
//#10 0xffffffff8193268e in __driver_probe_device (drv=drv@entry=0xffffffff82be1ac8 <virtio_pci_driver+104>, dev=dev@entry=0xffff888003b5e0c0) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:798
//#11 0xffffffff8193272a in driver_probe_device (drv=drv@entry=0xffffffff82be1ac8 <virtio_pci_driver+104>, dev=dev@entry=0xffff888003b5e0c0) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:828
//#12 0xffffffff819329b3 in __driver_attach (dev=0xffff888003b5e0c0, data=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1214
//#13 __driver_attach (dev=0xffff888003b5e0c0, data=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1154
//#14 0xffffffff8193020a in bus_for_each_dev (bus=<optimized out>, start=start@entry=0x0 <fixed_percpu_data>, data=data@entry=0xffffffff82be1ac8 <virtio_pci_driver+104>, fn=fn@entry=0xffffffff81932930 <__driver_attach at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1155>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/bus.c:368
//#15 0xffffffff81931f19 in driver_attach (drv=drv@entry=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1231
//#16 0xffffffff81931637 in bus_add_driver (drv=drv@entry=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/bus.c:673
//#17 0xffffffff81933a9d in driver_register (drv=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/driver.c:246
//#18 0xffffffff810019e6 in do_one_initcall (fn=0xffffffff832f2420 <virtio_pci_driver_init at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio_pci_common.c:691>) at /home/hawk/Desktop/mqemu/kernel/init/main.c:1238
//#19 0xffffffff832aa0ae in do_initcall_level (level=6, command_line=0xffff888003a593c0 "rdinit") at /home/hawk/Desktop/mqemu/kernel/init/main.c:1300
//#20 do_initcalls () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1316
//#21 do_basic_setup () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1335
//#22 kernel_init_freeable () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1548
//#23 0xffffffff81fddbd5 in kernel_init (unused=<optimized out>) at /home/hawk/Desktop/mqemu/kernel/init/main.c:1437
//#24 0xffffffff810bb27f in ret_from_fork (prev=<optimized out>, regs=0xffffc90000017f58, fn=0xffffffff81fddbc0 <kernel_init at /home/hawk/Desktop/mqemu/kernel/init/main.c:1429>, fn_arg=0x0 <fixed_percpu_data>) at /home/hawk/Desktop/mqemu/kernel/arch/x86/kernel/process.c:147
//#25 0xffffffff810022fa in ret_from_fork_asm () at /home/hawk/Desktop/mqemu/kernel/arch/x86/entry/entry_64.S:243
//#26 0x0000000000000000 in ?? ()
static void vp_reset(struct virtio_device *vdev)
{
    struct virtio_pci_device *vp_dev = to_vp_device(vdev);
    struct virtio_pci_modern_device *mdev = &vp_dev->mdev;

    /* 0 status means a reset. */
    vp_modern_set_status(mdev, 0);
    /* After writing 0 to device_status, the driver MUST wait for a read of
     * device_status to return 0 before reinitializing the device.
     * This will flush out the status write, and flush in device writes,
     * including MSI-X interrupts, if any.
     */
    while (vp_modern_get_status(mdev))
        msleep(1);
    ...
}
```

guest 写 `device_status` 时，KVM 把 MMIO 交给 QEMU。第一次进入 [**virtio_pci_common_write()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-pci.c#L1689) 的正是这次复位写，`addr=20` 对应 common 配置区中的 status 字段，写入值为 0：

```c
//#0  virtio_pci_common_write (opaque=0x55dcb33be5d0, addr=20, val=0, size=1) at ../hw/virtio/virtio-pci.c:1689
//#1  0x000055dc7db10ff6 in memory_region_write_accessor (mr=0x55dcb33bf110, addr=20, value=0x7ff6988e28e8, size=1, shift=0, mask=255, attrs=...) at ../system/memory.c:497
//#2  0x000055dc7db1134b in access_with_adjusted_size (addr=20, value=0x7ff6988e28e8, size=1, access_size_min=1, access_size_max=4, access_fn=0x55dc7db10f00 <memory_region_write_accessor>, mr=0x55dcb33bf110, attrs=...) at ../system/memory.c:573
//#3  0x000055dc7db144a4 in memory_region_dispatch_write (mr=0x55dcb33bf110, addr=20, data=0, op=MO_8, attrs=...) at ../system/memory.c:1521
//#4  0x000055dc7db224bc in flatview_write_continue_step (attrs=..., buf=0x7ff69a225028 "", len=1, mr_addr=20, l=0x7ff6988e29d0, mr=0x55dcb33bf110) at ../system/physmem.c:2713
//#5  0x000055dc7db22588 in flatview_write_continue (fv=0x7ff6040825e0, addr=4273979412, attrs=..., ptr=0x7ff69a225028, len=1, mr_addr=20, l=1, mr=0x55dcb33bf110) at ../system/physmem.c:2743
//#6  0x000055dc7db226a1 in flatview_write (fv=0x7ff6040825e0, addr=4273979412, attrs=..., buf=0x7ff69a225028, len=1) at ../system/physmem.c:2774
//#7  0x000055dc7db22a89 in address_space_write (as=0x55dc7ec61920 <address_space_memory>, addr=4273979412, attrs=..., buf=0x7ff69a225028, len=1) at ../system/physmem.c:2894
//#8  0x000055dc7db22aed in address_space_rw (as=0x55dc7ec61920 <address_space_memory>, addr=4273979412, attrs=..., buf=0x7ff69a225028, len=1, is_write=true) at ../system/physmem.c:2904
//#9  0x000055dc7db78388 in kvm_cpu_exec (cpu=0x55dcb2ab2b10) at ../accel/kvm/kvm-all.c:2912
//#10 0x000055dc7db7b28e in kvm_vcpu_thread_fn (arg=0x55dcb2ab2b10) at ../accel/kvm/kvm-accel-ops.c:50
//#11 0x000055dc7dd55f51 in qemu_thread_start (args=0x55dcb2abc200) at ../util/qemu-thread-posix.c:541
//#12 0x00007ff699e3973b in start_thread (arg=<optimized out>) at ./nptl/pthread_create.c:448
//#13 0x00007ff699eb74f8 in __GI___clone3 () at ../sysdeps/unix/sysv/linux/x86_64/clone3.S:78
static void virtio_pci_common_write(void *opaque, hwaddr addr,
                                    uint64_t val, unsigned size)
{
    ...
    switch (addr) {
    ...
    case VIRTIO_PCI_COMMON_STATUS:
        if (!(val & VIRTIO_CONFIG_S_DRIVER_OK)) {
            virtio_pci_stop_ioeventfd(proxy);
        }

        virtio_set_status(vdev, val & 0xFF);

        if (val & VIRTIO_CONFIG_S_DRIVER_OK) {
            virtio_pci_start_ioeventfd(proxy);
        }

        if (vdev->status == 0) {
            virtio_pci_reset(DEVICE(proxy));
        }
        break;
    ...
    }
}
```

`virtio_set_status()` 先处理状态位本身；当最终 `vdev->status` 变为 0 时，再调用 [**virtio_pci_reset()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-pci.c#L2424)。后者通过 [**virtio_bus_reset()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-bus.c#L102) 进入 [**virtio_reset()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio.c#L2127)，清空 `guest_features`、各队列的 desc/avail/used 地址和 `enabled` 标志，并调用设备类的 `reset` 回调，对 virtio-net 即 `virtio_net_reset()`：

```c
//#0  virtio_pci_reset (qdev=0x55dcb33be5d0) at ../hw/virtio/virtio-pci.c:2426
//#1  0x000055dc7d8d8494 in virtio_pci_common_write (opaque=0x55dcb33be5d0, addr=20, val=0, size=1) at ../hw/virtio/virtio-pci.c:1736
//#2  0x000055dc7db10ff6 in memory_region_write_accessor (mr=0x55dcb33bf110, addr=20, value=0x7ff6988e28e8, size=1, shift=0, mask=255, attrs=...) at ../system/memory.c:497
//#3  0x000055dc7db1134b in access_with_adjusted_size (addr=20, value=0x7ff6988e28e8, size=1, access_size_min=1, access_size_max=4, access_fn=0x55dc7db10f00 <memory_region_write_accessor>, mr=0x55dcb33bf110, attrs=...) at ../system/memory.c:573
//#4  0x000055dc7db144a4 in memory_region_dispatch_write (mr=0x55dcb33bf110, addr=20, data=0, op=MO_8, attrs=...) at ../system/memory.c:1521
//#5  0x000055dc7db224bc in flatview_write_continue_step (attrs=..., buf=0x7ff69a225028 "", len=1, mr_addr=20, l=0x7ff6988e29d0, mr=0x55dcb33bf110) at ../system/physmem.c:2713
//#6  0x000055dc7db22588 in flatview_write_continue (fv=0x7ff6040825e0, addr=4273979412, attrs=..., ptr=0x7ff69a225028, len=1, mr_addr=20, l=1, mr=0x55dcb33bf110) at ../system/physmem.c:2743
//#7  0x000055dc7db226a1 in flatview_write (fv=0x7ff6040825e0, addr=4273979412, attrs=..., buf=0x7ff69a225028, len=1) at ../system/physmem.c:2774
//#8  0x000055dc7db22a89 in address_space_write (as=0x55dc7ec61920 <address_space_memory>, addr=4273979412, attrs=..., buf=0x7ff69a225028, len=1) at ../system/physmem.c:2894
//#9  0x000055dc7db22aed in address_space_rw (as=0x55dc7ec61920 <address_space_memory>, addr=4273979412, attrs=..., buf=0x7ff69a225028, len=1, is_write=true) at ../system/physmem.c:2904
//#10 0x000055dc7db78388 in kvm_cpu_exec (cpu=0x55dcb2ab2b10) at ../accel/kvm/kvm-all.c:2912
//#11 0x000055dc7db7b28e in kvm_vcpu_thread_fn (arg=0x55dcb2ab2b10) at ../accel/kvm/kvm-accel-ops.c:50
//#12 0x000055dc7dd55f51 in qemu_thread_start (args=0x55dcb2abc200) at ../util/qemu-thread-posix.c:541
//#13 0x00007ff699e3973b in start_thread (arg=<optimized out>) at ./nptl/pthread_create.c:448
//#14 0x00007ff699eb74f8 in __GI___clone3 () at ../sysdeps/unix/sysv/linux/x86_64/clone3.S:78
static void virtio_pci_reset(DeviceState *qdev)
{
    VirtIOPCIProxy *proxy = VIRTIO_PCI(qdev);
    VirtioBusState *bus = VIRTIO_BUS(&proxy->bus);
    int i;

    virtio_bus_reset(bus);
    msix_unuse_all_vectors(&proxy->pci_dev);

    for (i = 0; i < VIRTIO_QUEUE_MAX; i++) {
        proxy->vqs[i].enabled = 0;
        proxy->vqs[i].reset = 0;
        proxy->vqs[i].num = 0;
        proxy->vqs[i].desc[0] = proxy->vqs[i].desc[1] = 0;
        proxy->vqs[i].avail[0] = proxy->vqs[i].avail[1] = 0;
        proxy->vqs[i].used[0] = proxy->vqs[i].used[1] = 0;
    }
}
```

复位完成后，`register_virtio_device()` 写入 `ACKNOWLEDGE`，`device_status` 变为 `0x01`。对应的 guest 栈停在 [**vp_set_status()**](https://elixir.bootlin.com/linux/v6.9-rc2/source/drivers/virtio/virtio_pci_modern.c#L380)，此时 `status=1`：

```c
//#0  vp_set_status (vdev=vdev@entry=0xffff8880042c9800, status=1 '\001') at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio_pci_modern.c:381
//#1  0xffffffff8168ef90 in virtio_add_status (dev=0xffff8880042c9800, status=1) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio.c:166
//#2  register_virtio_device (dev=dev@entry=0xffff8880042c9800) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio.c:464
//#3  0xffffffff81695910 in virtio_pci_probe (pci_dev=0xffff888003b5e000, id=<optimized out>) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio_pci_common.c:595
//#4  0xffffffff8160641d in local_pci_probe (_ddi=_ddi@entry=0xffffc90000017d28) at /home/hawk/Desktop/mqemu/kernel/drivers/pci/pci-driver.c:324
//#5  0xffffffff81606e89 in pci_call_probe (drv=<optimized out>, dev=0xffff888003b5e000, id=<optimized out>) at /home/hawk/Desktop/mqemu/kernel/drivers/pci/pci-driver.c:392
//#6  __pci_device_probe (drv=<optimized out>, pci_dev=0xffff888003b5e000) at /home/hawk/Desktop/mqemu/kernel/drivers/pci/pci-driver.c:417
//#7  pci_device_probe (dev=0xffff888003b5e0c0) at /home/hawk/Desktop/mqemu/kernel/drivers/pci/pci-driver.c:451
//#8  0xffffffff81932472 in call_driver_probe (dev=0xffff888003b5e0c0, drv=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:578
//#9  really_probe (dev=dev@entry=0xffff888003b5e0c0, drv=drv@entry=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:656
//#10 0xffffffff8193268e in __driver_probe_device (drv=drv@entry=0xffffffff82be1ac8 <virtio_pci_driver+104>, dev=dev@entry=0xffff888003b5e0c0) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:798
//#11 0xffffffff8193272a in driver_probe_device (drv=drv@entry=0xffffffff82be1ac8 <virtio_pci_driver+104>, dev=dev@entry=0xffff888003b5e0c0) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:828
//#12 0xffffffff819329b3 in __driver_attach (dev=0xffff888003b5e0c0, data=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1214
//#13 __driver_attach (dev=0xffff888003b5e0c0, data=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1154
//#14 0xffffffff8193020a in bus_for_each_dev (bus=<optimized out>, start=start@entry=0x0 <fixed_percpu_data>, data=data@entry=0xffffffff82be1ac8 <virtio_pci_driver+104>, fn=fn@entry=0xffffffff81932930 <__driver_attach at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1155>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/bus.c:368
//#15 0xffffffff81931f19 in driver_attach (drv=drv@entry=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1231
//#16 0xffffffff81931637 in bus_add_driver (drv=drv@entry=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/bus.c:673
//#17 0xffffffff81933a9d in driver_register (drv=0xffffffff82be1ac8 <virtio_pci_driver+104>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/driver.c:246
//#18 0xffffffff810019e6 in do_one_initcall (fn=0xffffffff832f2420 <virtio_pci_driver_init at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio_pci_common.c:691>) at /home/hawk/Desktop/mqemu/kernel/init/main.c:1238
//#19 0xffffffff832aa0ae in do_initcall_level (level=6, command_line=0xffff888003a593c0 "rdinit") at /home/hawk/Desktop/mqemu/kernel/init/main.c:1300
//#20 do_initcalls () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1316
//#21 do_basic_setup () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1335
//#22 kernel_init_freeable () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1548
//#23 0xffffffff81fddbd5 in kernel_init (unused=<optimized out>) at /home/hawk/Desktop/mqemu/kernel/init/main.c:1437
//#24 0xffffffff810bb27f in ret_from_fork (prev=<optimized out>, regs=0xffffc90000017f58, fn=0xffffffff81fddbc0 <kernel_init at /home/hawk/Desktop/mqemu/kernel/init/main.c:1429>, fn_arg=0x0 <fixed_percpu_data>) at /home/hawk/Desktop/mqemu/kernel/arch/x86/kernel/process.c:147
//#25 0xffffffff810022fa in ret_from_fork_asm () at /home/hawk/Desktop/mqemu/kernel/arch/x86/entry/entry_64.S:243
//#26 0x0000000000000000 in ?? ()
```

`device_add()` 之后，virtio 总线匹配到 `virtio_net` 驱动，进入 [**virtio_dev_probe()**](https://elixir.bootlin.com/linux/v6.9-rc2/source/drivers/virtio/virtio.c#L237)。它做的第一件事是写入 `DRIVER`，于是 `device_status` 变为 `0x03`：

```c
//#0  virtio_dev_probe (_d=0xffff8880042c9810) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio.c:238
//#1  0xffffffff81932472 in call_driver_probe (dev=0xffff8880042c9810, drv=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:578
//#2  really_probe (dev=dev@entry=0xffff8880042c9810, drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:656
//#3  0xffffffff8193268e in __driver_probe_device (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>, dev=dev@entry=0xffff8880042c9810) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:798
//#4  0xffffffff8193272a in driver_probe_device (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>, dev=dev@entry=0xffff8880042c9810) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:828
//#5  0xffffffff819329b3 in __driver_attach (dev=0xffff8880042c9810, data=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1214
//#6  __driver_attach (dev=0xffff8880042c9810, data=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1154
//#7  0xffffffff8193020a in bus_for_each_dev (bus=<optimized out>, start=start@entry=0x0 <fixed_percpu_data>, data=data@entry=0xffffffff82c10280 <virtio_net_driver>, fn=fn@entry=0xffffffff81932930 <__driver_attach at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1155>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/bus.c:368
//#8  0xffffffff81931f19 in driver_attach (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1231
//#9  0xffffffff81931637 in bus_add_driver (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/bus.c:673
//#10 0xffffffff81933a9d in driver_register (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/driver.c:246
//#11 0xffffffff8168ec0b in register_virtio_driver (driver=driver@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio.c:370
//#12 0xffffffff832fb86c in virtio_net_driver_init () at /home/hawk/Desktop/mqemu/kernel/drivers/net/virtio_net.c:5050
//#13 0xffffffff810019e6 in do_one_initcall (fn=0xffffffff832fb800 <virtio_net_driver_init at /home/hawk/Desktop/mqemu/kernel/drivers/net/virtio_net.c:5037>) at /home/hawk/Desktop/mqemu/kernel/init/main.c:1238
//#14 0xffffffff832aa0ae in do_initcall_level (level=6, command_line=0xffff888003a593c0 "rdinit") at /home/hawk/Desktop/mqemu/kernel/init/main.c:1300
//#15 do_initcalls () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1316
//#16 do_basic_setup () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1335
//#17 kernel_init_freeable () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1548
//#18 0xffffffff81fddbd5 in kernel_init (unused=<optimized out>) at /home/hawk/Desktop/mqemu/kernel/init/main.c:1437
//#19 0xffffffff810bb27f in ret_from_fork (prev=<optimized out>, regs=0xffffc90000017f58, fn=0xffffffff81fddbc0 <kernel_init at /home/hawk/Desktop/mqemu/kernel/init/main.c:1429>, fn_arg=0x0 <fixed_percpu_data>) at /home/hawk/Desktop/mqemu/kernel/arch/x86/kernel/process.c:147
//#20 0xffffffff810022fa in ret_from_fork_asm () at /home/hawk/Desktop/mqemu/kernel/arch/x86/entry/entry_64.S:243
//#21 0x0000000000000000 in ?? ()
static int virtio_dev_probe(struct device *_d)
{
    ...
    /* We have a driver! */
    virtio_add_status(dev, VIRTIO_CONFIG_S_DRIVER);
    ...
}
```

可以看到，复位和 `ACKNOWLEDGE` 发生在 virtio 设备注册期间，`DRIVER` 发生在 virtio 总线 probe 期间。这三步都还没有进入 `virtnet_probe()` 的设备私有逻辑。

## 特性协商

`device_status` 只标记初始化进行到了哪一步，真正决定双方如何工作的是 64 位特性位。modern virtio-pci 通过 common 配置区的 `device_feature_select` / `device_feature` 向 guest 暴露设备特性，guest 再通过 `guest_feature_select` / `guest_feature` 写回自己选择的子集。

[**virtio_dev_probe()**](https://elixir.bootlin.com/linux/v6.9-rc2/source/drivers/virtio/virtio.c#L237) 在写入 `DRIVER` 之后读取设备特性，与驱动的 `feature_table` 求交，并保留 transport 特性，随后调用 `finalize_features`：

```c
static int virtio_dev_probe(struct device *_d)
{
    ...
    device_features = dev->config->get_features(dev);
    ...
    if (device_features & (1ULL << VIRTIO_F_VERSION_1))
        dev->features = driver_features & device_features;
    else
        dev->features = driver_features_legacy & device_features;

    for (i = VIRTIO_TRANSPORT_F_START; i < VIRTIO_TRANSPORT_F_END; i++)
        if (device_features & (1ULL << i))
            __virtio_set_bit(dev, i);

    err = dev->config->finalize_features(dev);
    ...
    if (drv->validate) {
        u64 features = dev->features;
        err = drv->validate(dev);
        ...
        if (features != dev->features) {
            err = dev->config->finalize_features(dev);
            ...
        }
    }

    err = virtio_features_ok(dev);
    ...
}
```

guest 读取特性时，[**vp_modern_get_features()**](https://elixir.bootlin.com/linux/v6.9-rc2/source/drivers/virtio/virtio_pci_modern_dev.c#L396) 分两次选择 32 位页，拼出完整的 64 位 `device_features`：

```c
u64 vp_modern_get_features(struct virtio_pci_modern_device *mdev)
{
    struct virtio_pci_common_cfg __iomem *cfg = mdev->common;
    u64 features;

    vp_iowrite32(0, &cfg->device_feature_select);
    features = vp_ioread32(&cfg->device_feature);
    vp_iowrite32(1, &cfg->device_feature_select);
    features |= ((u64)vp_ioread32(&cfg->device_feature) << 32);

    return features;
}
```

QEMU 在 [**virtio_pci_common_read()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-pci.c#L1594) 中按 `dfselect` 返回 `host_features`。这些 host 特性已在设备 realize 阶段由 [**virtio_net_get_features()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/net/virtio-net.c#L790) 与后端能力合并完成，guest 读到的就是这份结果：

```c
    case VIRTIO_PCI_COMMON_DF:
        if (proxy->dfselect <= 1) {
            VirtioDeviceClass *vdc = VIRTIO_DEVICE_GET_CLASS(vdev);

            val = (vdev->host_features & ~vdc->legacy_features) >>
                (32 * proxy->dfselect);
        }
        break;
```

写回 guest 特性由 [**vp_finalize_features()**](https://elixir.bootlin.com/linux/v6.9-rc2/source/drivers/virtio/virtio_pci_modern.c#L265) 完成。它让 virtio-ring 与 virtio-pci 再筛选一次 transport 特性，确认 `VIRTIO_F_VERSION_1` 和 common 配置区长度后，调用 `vp_modern_set_features()` 写入设备：

```c
//#0  vp_finalize_features (vdev=0xffff8880042c9800) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio_pci_modern.c:266
//#1  0xffffffff8168f366 in virtio_dev_probe (_d=0xffff8880042c9810) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio.c:282
//#2  0xffffffff81932472 in call_driver_probe (dev=0xffff8880042c9810, drv=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:578
//#3  really_probe (dev=dev@entry=0xffff8880042c9810, drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:656
//#4  0xffffffff8193268e in __driver_probe_device (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>, dev=dev@entry=0xffff8880042c9810) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:798
//#5  0xffffffff8193272a in driver_probe_device (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>, dev=dev@entry=0xffff8880042c9810) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:828
//#6  0xffffffff819329b3 in __driver_attach (dev=0xffff8880042c9810, data=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1214
//#7  __driver_attach (dev=0xffff8880042c9810, data=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1154
//#8  0xffffffff8193020a in bus_for_each_dev (bus=<optimized out>, start=start@entry=0x0 <fixed_percpu_data>, data=data@entry=0xffffffff82c10280 <virtio_net_driver>, fn=fn@entry=0xffffffff81932930 <__driver_attach at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1155>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/bus.c:368
//#9  0xffffffff81931f19 in driver_attach (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1231
//#10 0xffffffff81931637 in bus_add_driver (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/bus.c:673
//#11 0xffffffff81933a9d in driver_register (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/driver.c:246
//#12 0xffffffff8168ec0b in register_virtio_driver (driver=driver@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio.c:370
//#13 0xffffffff832fb86c in virtio_net_driver_init () at /home/hawk/Desktop/mqemu/kernel/drivers/net/virtio_net.c:5050
//#14 0xffffffff810019e6 in do_one_initcall (fn=0xffffffff832fb800 <virtio_net_driver_init at /home/hawk/Desktop/mqemu/kernel/drivers/net/virtio_net.c:5037>) at /home/hawk/Desktop/mqemu/kernel/init/main.c:1238
//#15 0xffffffff832aa0ae in do_initcall_level (level=6, command_line=0xffff888003a593c0 "rdinit") at /home/hawk/Desktop/mqemu/kernel/init/main.c:1300
//#16 do_initcalls () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1316
//#17 do_basic_setup () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1335
//#18 kernel_init_freeable () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1548
//#19 0xffffffff81fddbd5 in kernel_init (unused=<optimized out>) at /home/hawk/Desktop/mqemu/kernel/init/main.c:1437
//#20 0xffffffff810bb27f in ret_from_fork (prev=<optimized out>, regs=0xffffc90000017f58, fn=0xffffffff81fddbc0 <kernel_init at /home/hawk/Desktop/mqemu/kernel/init/main.c:1429>, fn_arg=0x0 <fixed_percpu_data>) at /home/hawk/Desktop/mqemu/kernel/arch/x86/kernel/process.c:147
//#21 0xffffffff810022fa in ret_from_fork_asm () at /home/hawk/Desktop/mqemu/kernel/arch/x86/entry/entry_64.S:243
//#22 0x0000000000000000 in ?? ()
static int vp_finalize_features(struct virtio_device *vdev)
{
    ...
    vring_transport_features(vdev);
    vp_transport_features(vdev, features);
    ...
    vp_modern_set_features(&vp_dev->mdev, vdev->features);
    return 0;
}
```

QEMU 收到 guest 特性写之后，进入 [**virtio_set_features()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio.c#L2920)，再调用 virtio-net 的 [**virtio_net_set_features()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/net/virtio-net.c#L986)，按协商结果设置多队列、合并接收缓冲等设备状态：

```c
//#0  virtio_set_features (vdev=0x55dcb33c6ac0, val=816807972) at ../hw/virtio/virtio.c:2922
//#1  0x000055dc7d8d83b0 in virtio_pci_common_write (opaque=0x55dcb33be5d0, addr=12, val=816807972, size=4) at ../hw/virtio/virtio-pci.c:1707
//#2  0x000055dc7db10ff6 in memory_region_write_accessor (mr=0x55dcb33bf110, addr=12, value=0x7ff6988e28e8, size=4, shift=0, mask=4294967295, attrs=...) at ../system/memory.c:497
//#3  0x000055dc7db1134b in access_with_adjusted_size (addr=12, value=0x7ff6988e28e8, size=4, access_size_min=1, access_size_max=4, access_fn=0x55dc7db10f00 <memory_region_write_accessor>, mr=0x55dcb33bf110, attrs=...) at ../system/memory.c:573
//#4  0x000055dc7db144a4 in memory_region_dispatch_write (mr=0x55dcb33bf110, addr=12, data=816807972, op=MO_32, attrs=...) at ../system/memory.c:1521
//#5  0x000055dc7db224bc in flatview_write_continue_step (attrs=..., buf=0x7ff69a225028 "$\200\2570", len=4, mr_addr=12, l=0x7ff6988e29d0, mr=0x55dcb33bf110) at ../system/physmem.c:2713
//#6  0x000055dc7db22588 in flatview_write_continue (fv=0x7ff6040825e0, addr=4273979404, attrs=..., ptr=0x7ff69a225028, len=4, mr_addr=12, l=4, mr=0x55dcb33bf110) at ../system/physmem.c:2743
//#7  0x000055dc7db226a1 in flatview_write (fv=0x7ff6040825e0, addr=4273979404, attrs=..., buf=0x7ff69a225028, len=4) at ../system/physmem.c:2774
//#8  0x000055dc7db22a89 in address_space_write (as=0x55dc7ec61920 <address_space_memory>, addr=4273979404, attrs=..., buf=0x7ff69a225028, len=4) at ../system/physmem.c:2894
//#9  0x000055dc7db22aed in address_space_rw (as=0x55dc7ec61920 <address_space_memory>, addr=4273979404, attrs=..., buf=0x7ff69a225028, len=4, is_write=true) at ../system/physmem.c:2904
//#10 0x000055dc7db78388 in kvm_cpu_exec (cpu=0x55dcb2ab2b10) at ../accel/kvm/kvm-all.c:2912
//#11 0x000055dc7db7b28e in kvm_vcpu_thread_fn (arg=0x55dcb2ab2b10) at ../accel/kvm/kvm-accel-ops.c:50
//#12 0x000055dc7dd55f51 in qemu_thread_start (args=0x55dcb2abc200) at ../util/qemu-thread-posix.c:541
//#13 0x00007ff699e3973b in start_thread (arg=<optimized out>) at ./nptl/pthread_create.c:448
//#14 0x00007ff699eb74f8 in __GI___clone3 () at ../sysdeps/unix/sysv/linux/x86_64/clone3.S:78
int virtio_set_features(VirtIODevice *vdev, uint64_t val)
{
    ...
    if (vdev->status & VIRTIO_CONFIG_S_FEATURES_OK) {
        return -EINVAL;
    }
    ...
    ret = virtio_set_features_nocheck(vdev, val);
    ...
}
```

在请求设备确认之前，virtio-net 还可以通过 `virtnet_validate()` 检查特性组合。例如 MTU 小于最小值时清掉 `VIRTIO_NET_F_MTU`，缺少 MAC 特性时去掉 `VIRTIO_NET_F_STANDBY`。若校验改动了特性，`virtio_dev_probe()` 会再次调用 `finalize_features()`。

最后由 [**virtio_features_ok()**](https://elixir.bootlin.com/linux/v6.9-rc2/source/drivers/virtio/virtio.c#L171) 写入 `FEATURES_OK`，并立即回读 `device_status`。只有该位仍然存在，协商才算完成，此时 `device_status` 为 `0x0B`：

```c
static int virtio_features_ok(struct virtio_device *dev)
{
    ...
    virtio_add_status(dev, VIRTIO_CONFIG_S_FEATURES_OK);
    status = dev->config->get_status(dev);
    if (!(status & VIRTIO_CONFIG_S_FEATURES_OK)) {
        dev_err(&dev->dev, "virtio: device refuses features: %x\n",
            status);
        return -ENODEV;
    }
    return 0;
}
```

QEMU 在 [**virtio_set_status()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio.c#L2028) 中处理这次写入。当 `FEATURES_OK` 从 0 变为 1 时，它调用 `virtio_validate_features()`；校验失败则直接返回，不更新 `vdev->status`。guest 回读时看不到 `FEATURES_OK`，便知道设备拒绝了刚才的特性组合：

```c
int virtio_set_status(VirtIODevice *vdev, uint8_t val)
{
    ...
    if (virtio_vdev_has_feature(vdev, VIRTIO_F_VERSION_1)) {
        if (!(vdev->status & VIRTIO_CONFIG_S_FEATURES_OK) &&
            val & VIRTIO_CONFIG_S_FEATURES_OK) {
            int ret = virtio_validate_features(vdev);

            if (ret) {
                return ret;
            }
        }
    }
    ...
    vdev->status = val;
    return 0;
}
```

## 设备探测

`FEATURES_OK` 被设备保留之后，驱动才可以安全读取设备配置空间。`virtio_dev_probe()` 随后调用 `drv->probe()`，对 virtio-net 即 [**virtnet_probe()**](https://elixir.bootlin.com/linux/v6.9-rc2/source/drivers/net/virtio_net.c#L4624)：

```c
//#0  virtnet_probe (vdev=0xffff8880042c9800) at /home/hawk/Desktop/mqemu/kernel/drivers/net/virtio_net.c:4625
//#1  0xffffffff8168f3fd in virtio_dev_probe (_d=0xffff8880042c9810) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio.c:311
//#2  0xffffffff81932472 in call_driver_probe (dev=0xffff8880042c9810, drv=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:578
//#3  really_probe (dev=dev@entry=0xffff8880042c9810, drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:656
//#4  0xffffffff8193268e in __driver_probe_device (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>, dev=dev@entry=0xffff8880042c9810) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:798
//#5  0xffffffff8193272a in driver_probe_device (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>, dev=dev@entry=0xffff8880042c9810) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:828
//#6  0xffffffff819329b3 in __driver_attach (dev=0xffff8880042c9810, data=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1214
//#7  __driver_attach (dev=0xffff8880042c9810, data=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1154
//#8  0xffffffff8193020a in bus_for_each_dev (bus=<optimized out>, start=start@entry=0x0 <fixed_percpu_data>, data=data@entry=0xffffffff82c10280 <virtio_net_driver>, fn=fn@entry=0xffffffff81932930 <__driver_attach at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1155>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/bus.c:368
//#9  0xffffffff81931f19 in driver_attach (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1231
//#10 0xffffffff81931637 in bus_add_driver (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/bus.c:673
//#11 0xffffffff81933a9d in driver_register (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/driver.c:246
//#12 0xffffffff8168ec0b in register_virtio_driver (driver=driver@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio.c:370
//#13 0xffffffff832fb86c in virtio_net_driver_init () at /home/hawk/Desktop/mqemu/kernel/drivers/net/virtio_net.c:5050
//#14 0xffffffff810019e6 in do_one_initcall (fn=0xffffffff832fb800 <virtio_net_driver_init at /home/hawk/Desktop/mqemu/kernel/drivers/net/virtio_net.c:5037>) at /home/hawk/Desktop/mqemu/kernel/init/main.c:1238
//#15 0xffffffff832aa0ae in do_initcall_level (level=6, command_line=0xffff888003a593c0 "rdinit") at /home/hawk/Desktop/mqemu/kernel/init/main.c:1300
//#16 do_initcalls () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1316
//#17 do_basic_setup () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1335
//#18 kernel_init_freeable () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1548
//#19 0xffffffff81fddbd5 in kernel_init (unused=<optimized out>) at /home/hawk/Desktop/mqemu/kernel/init/main.c:1437
//#20 0xffffffff810bb27f in ret_from_fork (prev=<optimized out>, regs=0xffffc90000017f58, fn=0xffffffff81fddbc0 <kernel_init at /home/hawk/Desktop/mqemu/kernel/init/main.c:1429>, fn_arg=0x0 <fixed_percpu_data>) at /home/hawk/Desktop/mqemu/kernel/arch/x86/kernel/process.c:147
//#21 0xffffffff810022fa in ret_from_fork_asm () at /home/hawk/Desktop/mqemu/kernel/arch/x86/entry/entry_64.S:243
//#22 0x0000000000000000 in ?? ()
static int virtnet_probe(struct virtio_device *vdev)
{
    ...
    max_queue_pairs = 1;
    if (virtio_has_feature(vdev, VIRTIO_NET_F_MQ) || virtio_has_feature(vdev, VIRTIO_NET_F_RSS))
        max_queue_pairs =
             virtio_cread16(vdev, offsetof(struct virtio_net_config, max_virtqueue_pairs));
    ...
    if (virtio_has_feature(vdev, VIRTIO_NET_F_MAC)) {
        u8 addr[ETH_ALEN];
        virtio_cread_bytes(vdev,
                           offsetof(struct virtio_net_config, mac),
                           addr, ETH_ALEN);
        eth_hw_addr_set(dev, addr);
    }
    ...
    if (virtio_has_feature(vdev, VIRTIO_NET_F_MTU)) {
        mtu = virtio_cread16(vdev,
                             offsetof(struct virtio_net_config, mtu));
        ...
        dev->mtu = mtu;
    }
    ...
    err = init_vqs(vi);
    ...
}
```

`virtio_cread*()` 最终落到 virtio-pci 的 `vp_get()`，按偏移读取 DEVICE_CFG。QEMU 侧对应 [**virtio_pci_device_read()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio-pci.c#L1876)，再进入 `virtio_config_modern_read*()`，由 [**virtio_net_get_config()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/net/virtio-net.c#L140) 填好 `struct virtio_net_config` 后按字节返回：

```c
//#0  virtio_net_get_config (vdev=0x55dcb33c6ac0, config=0x55dcb33bad80 "") at ../hw/net/virtio-net.c:142
//#1  0x000055dc7daf9d6c in virtio_config_modern_readb (vdev=0x55dcb33c6ac0, addr=0) at ../hw/virtio/virtio-config-io.c:118
//#2  0x000055dc7d8d8ce8 in virtio_pci_device_read (opaque=0x55dcb33be5d0, addr=0, size=1) at ../hw/virtio/virtio-pci.c:1889
//#3  0x000055dc7db10d06 in memory_region_read_accessor (mr=0x55dcb33bf350, addr=0, value=0x7ff6988e2958, size=1, shift=0, mask=255, attrs=...) at ../system/memory.c:445
//#4  0x000055dc7db1134b in access_with_adjusted_size (addr=0, value=0x7ff6988e2958, size=1, access_size_min=1, access_size_max=4, access_fn=0x55dc7db10cbb <memory_region_read_accessor>, mr=0x55dcb33bf350, attrs=...) at ../system/memory.c:573
//#5  0x000055dc7db140d9 in memory_region_dispatch_read1 (mr=0x55dcb33bf350, addr=0, pval=0x7ff6988e2958, size=1, attrs=...) at ../system/memory.c:1426
//#6  0x000055dc7db14208 in memory_region_dispatch_read (mr=0x55dcb33bf350, addr=0, pval=0x7ff6988e2958, op=MO_8, attrs=...) at ../system/memory.c:1459
//#7  0x000055dc7db22789 in flatview_read_continue_step (attrs=..., buf=0x7ff69a225028 "", len=1, mr_addr=0, l=0x7ff6988e29d0, mr=0x55dcb33bf350) at ../system/physmem.c:2794
//#8  0x000055dc7db2286d in flatview_read_continue (fv=0x7ff6040825e0, addr=4273987584, attrs=..., ptr=0x7ff69a225028, len=1, mr_addr=0, l=1, mr=0x55dcb33bf350) at ../system/physmem.c:2835
//#9  0x000055dc7db22986 in flatview_read (fv=0x7ff6040825e0, addr=4273987584, attrs=..., buf=0x7ff69a225028, len=1) at ../system/physmem.c:2865
//#10 0x000055dc7db22a02 in address_space_read_full (as=0x55dc7ec61920 <address_space_memory>, addr=4273987584, attrs=..., buf=0x7ff69a225028, len=1) at ../system/physmem.c:2878
//#11 0x000055dc7db22b0d in address_space_rw (as=0x55dc7ec61920 <address_space_memory>, addr=4273987584, attrs=..., buf=0x7ff69a225028, len=1, is_write=false) at ../system/physmem.c:2906
//#12 0x000055dc7db78388 in kvm_cpu_exec (cpu=0x55dcb2ab2b10) at ../accel/kvm/kvm-all.c:2912
//#13 0x000055dc7db7b28e in kvm_vcpu_thread_fn (arg=0x55dcb2ab2b10) at ../accel/kvm/kvm-accel-ops.c:50
//#14 0x000055dc7dd55f51 in qemu_thread_start (args=0x55dcb2abc200) at ../util/qemu-thread-posix.c:541
//#15 0x00007ff699e3973b in start_thread (arg=<optimized out>) at ./nptl/pthread_create.c:448
//#16 0x00007ff699eb74f8 in __GI___clone3 () at ../sysdeps/unix/sysv/linux/x86_64/clone3.S:78
static void virtio_net_get_config(VirtIODevice *vdev, uint8_t *config)
{
    VirtIONet *n = VIRTIO_NET(vdev);
    struct virtio_net_config netcfg;
    ...
    virtio_stw_p(vdev, &netcfg.status, n->status);
    virtio_stw_p(vdev, &netcfg.max_virtqueue_pairs, n->max_queue_pairs);
    virtio_stw_p(vdev, &netcfg.mtu, n->net_conf.mtu);
    memcpy(netcfg.mac, n->mac, ETH_ALEN);
    ...
    memcpy(config, &netcfg, n->config_size);
}
```

这一阶段根据已协商的特性读取 MAC、MTU、`max_virtqueue_pairs` 等字段，并分配 `net_device`。队列的创建与使能放到下一节。

## virtqueue设置

`virtnet_probe()` 在读完设备配置后调用 `init_vqs()`，再进入 [**vp_modern_find_vqs()**](https://elixir.bootlin.com/linux/v6.9-rc2/source/drivers/virtio/virtio_pci_modern.c#L596)。本次抓栈中 `nvqs=3`，对应一对 RX/TX 队列加上控制队列：

```c
//#0  vp_modern_find_vqs (vdev=0xffff8880042c9800, nvqs=3, vqs=0xffff88800f432160, callbacks=0xffff88800f432180, names=0xffff88800f4321a0, ctx=0xffff888004196ce8, desc=0x0 <fixed_percpu_data>) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio_pci_modern.c:601
//#1  0xffffffff819e3e34 in virtio_find_vqs_ctx (vdev=<optimized out>, nvqs=3, vqs=0xffff88800f432160, callbacks=0xffff88800f432180, names=0xffff88800f4321a0, ctx=0xffff888004196ce8, desc=0x0 <fixed_percpu_data>) at /home/hawk/Desktop/mqemu/kernel/include/linux/virtio_config.h:242
//#2  virtnet_find_vqs (vi=0xffff88800fca6920) at /home/hawk/Desktop/mqemu/kernel/drivers/net/virtio_net.c:4389
//#3  init_vqs (vi=0xffff88800fca6920) at /home/hawk/Desktop/mqemu/kernel/drivers/net/virtio_net.c:4478
//#4  0xffffffff819e4b86 in virtnet_probe (vdev=0xffff8880042c9800) at /home/hawk/Desktop/mqemu/kernel/drivers/net/virtio_net.c:4799
//#5  0xffffffff8168f3fd in virtio_dev_probe (_d=0xffff8880042c9810) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio.c:311
//#6  0xffffffff81932472 in call_driver_probe (dev=0xffff8880042c9810, drv=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:578
//#7  really_probe (dev=dev@entry=0xffff8880042c9810, drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:656
//#8  0xffffffff8193268e in __driver_probe_device (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>, dev=dev@entry=0xffff8880042c9810) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:798
//#9  0xffffffff8193272a in driver_probe_device (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>, dev=dev@entry=0xffff8880042c9810) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:828
//#10 0xffffffff819329b3 in __driver_attach (dev=0xffff8880042c9810, data=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1214
//#11 __driver_attach (dev=0xffff8880042c9810, data=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1154
//#12 0xffffffff8193020a in bus_for_each_dev (bus=<optimized out>, start=start@entry=0x0 <fixed_percpu_data>, data=data@entry=0xffffffff82c10280 <virtio_net_driver>, fn=fn@entry=0xffffffff81932930 <__driver_attach at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1155>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/bus.c:368
//#13 0xffffffff81931f19 in driver_attach (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1231
//#14 0xffffffff81931637 in bus_add_driver (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/bus.c:673
//#15 0xffffffff81933a9d in driver_register (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/driver.c:246
//#16 0xffffffff8168ec0b in register_virtio_driver (driver=driver@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio.c:370
//#17 0xffffffff832fb86c in virtio_net_driver_init () at /home/hawk/Desktop/mqemu/kernel/drivers/net/virtio_net.c:5050
//#18 0xffffffff810019e6 in do_one_initcall (fn=0xffffffff832fb800 <virtio_net_driver_init at /home/hawk/Desktop/mqemu/kernel/drivers/net/virtio_net.c:5037>) at /home/hawk/Desktop/mqemu/kernel/init/main.c:1238
//#19 0xffffffff832aa0ae in do_initcall_level (level=6, command_line=0xffff888003a593c0 "rdinit") at /home/hawk/Desktop/mqemu/kernel/init/main.c:1300
//#20 do_initcalls () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1316
//#21 do_basic_setup () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1335
//#22 kernel_init_freeable () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1548
//#23 0xffffffff81fddbd5 in kernel_init (unused=<optimized out>) at /home/hawk/Desktop/mqemu/kernel/init/main.c:1437
//#24 0xffffffff810bb27f in ret_from_fork (prev=<optimized out>, regs=0xffffc90000017f58, fn=0xffffffff81fddbc0 <kernel_init at /home/hawk/Desktop/mqemu/kernel/init/main.c:1429>, fn_arg=0x0 <fixed_percpu_data>) at /home/hawk/Desktop/mqemu/kernel/arch/x86/kernel/process.c:147
//#25 0xffffffff810022fa in ret_from_fork_asm () at /home/hawk/Desktop/mqemu/kernel/arch/x86/entry/entry_64.S:243
//#26 0x0000000000000000 in ?? ()
static int vp_modern_find_vqs(struct virtio_device *vdev, unsigned int nvqs,
                              struct virtqueue *vqs[],
                              vq_callback_t *callbacks[],
                              const char * const names[], const bool *ctx,
                              struct irq_affinity *desc)
{
    struct virtio_pci_device *vp_dev = to_vp_device(vdev);
    struct virtqueue *vq;
    int rc = vp_find_vqs(vdev, nvqs, vqs, callbacks, names, ctx, desc);

    if (rc)
        return rc;

    /* Select and activate all queues. Has to be done last: once we do
     * this, there's no way to go back except reset.
     */
    list_for_each_entry(vq, &vdev->vqs, list)
        vp_modern_set_queue_enable(&vp_dev->mdev, vq->index, true);

    return 0;
}
```

`vp_find_vqs()` 优先为每个队列申请 MSI-X 向量，然后逐队列调用 `setup_vq()`。后者创建 guest 侧 vring，再由 `vp_active_vq()` 写入队列大小、desc/avail/used 地址和 MSI-X 向量。这些写操作到达 QEMU 后，大小和向量会立即生效，三个环的地址则先缓存在 `proxy->vqs[]` 中，队列此时仍未使能。

所有队列都配置成功后，`vp_modern_find_vqs()` 才统一写 `queue_enable=1`。规范要求这一步放在最后，因为队列一旦使能，恢复手段通常只剩复位。QEMU 在 `VIRTIO_PCI_COMMON_Q_ENABLE` 分支中提交缓存的 vring 地址，置 `enabled=1`，并调用 [**virtio_queue_enable()**](https://elixir.bootlin.com/qemu/v9.0.0-rc2/source/hw/virtio/virtio.c#L2104)：

```c
//#0  virtio_queue_enable (vdev=0x55dcb33c6ac0, queue_index=0) at ../hw/virtio/virtio.c:2106
//#1  0x000055dc7d8d8826 in virtio_pci_common_write (opaque=0x55dcb33be5d0, addr=28, val=1, size=2) at ../hw/virtio/virtio-pci.c:1777
//#2  0x000055dc7db10ff6 in memory_region_write_accessor (mr=0x55dcb33bf110, addr=28, value=0x7ff6988e28e8, size=2, shift=0, mask=65535, attrs=...) at ../system/memory.c:497
//#3  0x000055dc7db1134b in access_with_adjusted_size (addr=28, value=0x7ff6988e28e8, size=2, access_size_min=1, access_size_max=4, access_fn=0x55dc7db10f00 <memory_region_write_accessor>, mr=0x55dcb33bf110, attrs=...) at ../system/memory.c:573
//#4  0x000055dc7db144a4 in memory_region_dispatch_write (mr=0x55dcb33bf110, addr=28, data=1, op=MO_16, attrs=...) at ../system/memory.c:1521
//#5  0x000055dc7db224bc in flatview_write_continue_step (attrs=..., buf=0x7ff69a225028 "\001", len=2, mr_addr=28, l=0x7ff6988e29d0, mr=0x55dcb33bf110) at ../system/physmem.c:2713
//#6  0x000055dc7db22588 in flatview_write_continue (fv=0x7ff6040825e0, addr=4273979420, attrs=..., ptr=0x7ff69a225028, len=2, mr_addr=28, l=2, mr=0x55dcb33bf110) at ../system/physmem.c:2743
//#7  0x000055dc7db226a1 in flatview_write (fv=0x7ff6040825e0, addr=4273979420, attrs=..., buf=0x7ff69a225028, len=2) at ../system/physmem.c:2774
//#8  0x000055dc7db22a89 in address_space_write (as=0x55dc7ec61920 <address_space_memory>, addr=4273979420, attrs=..., buf=0x7ff69a225028, len=2) at ../system/physmem.c:2894
//#9  0x000055dc7db22aed in address_space_rw (as=0x55dc7ec61920 <address_space_memory>, addr=4273979420, attrs=..., buf=0x7ff69a225028, len=2, is_write=true) at ../system/physmem.c:2904
//#10 0x000055dc7db78388 in kvm_cpu_exec (cpu=0x55dcb2ab2b10) at ../accel/kvm/kvm-all.c:2912
//#11 0x000055dc7db7b28e in kvm_vcpu_thread_fn (arg=0x55dcb2ab2b10) at ../accel/kvm/kvm-accel-ops.c:50
//#12 0x000055dc7dd55f51 in qemu_thread_start (args=0x55dcb2abc200) at ../util/qemu-thread-posix.c:541
//#13 0x00007ff699e3973b in start_thread (arg=<optimized out>) at ./nptl/pthread_create.c:448
//#14 0x00007ff699eb74f8 in __GI___clone3 () at ../sysdeps/unix/sysv/linux/x86_64/clone3.S:78
    case VIRTIO_PCI_COMMON_Q_ENABLE:
        if (val == 1) {
            virtio_queue_set_num(vdev, vdev->queue_sel,
                                 proxy->vqs[vdev->queue_sel].num);
            virtio_queue_set_rings(vdev, vdev->queue_sel,
                       ((uint64_t)proxy->vqs[vdev->queue_sel].desc[1]) << 32 |
                       proxy->vqs[vdev->queue_sel].desc[0],
                       ((uint64_t)proxy->vqs[vdev->queue_sel].avail[1]) << 32 |
                       proxy->vqs[vdev->queue_sel].avail[0],
                       ((uint64_t)proxy->vqs[vdev->queue_sel].used[1]) << 32 |
                       proxy->vqs[vdev->queue_sel].used[0]);
            proxy->vqs[vdev->queue_sel].enabled = 1;
            proxy->vqs[vdev->queue_sel].reset = 0;
            virtio_queue_enable(vdev, vdev->queue_sel);
        } else {
            virtio_error(vdev, "wrong value for queue_enable %"PRIx64, val);
        }
        break;
```

至此队列已经可以被设备访问，但 `device_status` 仍是 `0x0B`。驱动还要完成 netdevice 注册并写入 `DRIVER_OK`，设备才会进入可通知的运行态。

## 设备使能

`virtnet_probe()` 在注册 `net_device` 之后调用 [**virtio_device_ready()**](https://elixir.bootlin.com/linux/v6.9-rc2/source/include/linux/virtio_config.h#L273)，把 `DRIVER_OK` 写入 `device_status`，状态值变为 `0x0F`：

```c
//#0  vp_modern_set_status (mdev=mdev@entry=0xffff8880042c9b28, status=status@entry=15 '\017') at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio_pci_modern_dev.c:484
//#1  0xffffffff8169520a in vp_set_status (vdev=0xffff8880042c9800, status=15 '\017') at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio_pci_modern.c:386
//#2  0xffffffff819e4cee in virtio_device_ready (dev=0xffff8880042c9800) at /home/hawk/Desktop/mqemu/kernel/include/linux/virtio_config.h:301
//#3  virtnet_probe (vdev=0xffff8880042c9800) at /home/hawk/Desktop/mqemu/kernel/drivers/net/virtio_net.c:4856
//#4  0xffffffff8168f3fd in virtio_dev_probe (_d=0xffff8880042c9810) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio.c:311
//#5  0xffffffff81932472 in call_driver_probe (dev=0xffff8880042c9810, drv=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:578
//#6  really_probe (dev=dev@entry=0xffff8880042c9810, drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:656
//#7  0xffffffff8193268e in __driver_probe_device (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>, dev=dev@entry=0xffff8880042c9810) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:798
//#8  0xffffffff8193272a in driver_probe_device (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>, dev=dev@entry=0xffff8880042c9810) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:828
//#9  0xffffffff819329b3 in __driver_attach (dev=0xffff8880042c9810, data=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1214
//#10 __driver_attach (dev=0xffff8880042c9810, data=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1154
//#11 0xffffffff8193020a in bus_for_each_dev (bus=<optimized out>, start=start@entry=0x0 <fixed_percpu_data>, data=data@entry=0xffffffff82c10280 <virtio_net_driver>, fn=fn@entry=0xffffffff81932930 <__driver_attach at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1155>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/bus.c:368
//#12 0xffffffff81931f19 in driver_attach (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/dd.c:1231
//#13 0xffffffff81931637 in bus_add_driver (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/bus.c:673
//#14 0xffffffff81933a9d in driver_register (drv=drv@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/base/driver.c:246
//#15 0xffffffff8168ec0b in register_virtio_driver (driver=driver@entry=0xffffffff82c10280 <virtio_net_driver>) at /home/hawk/Desktop/mqemu/kernel/drivers/virtio/virtio.c:370
//#16 0xffffffff832fb86c in virtio_net_driver_init () at /home/hawk/Desktop/mqemu/kernel/drivers/net/virtio_net.c:5050
//#17 0xffffffff810019e6 in do_one_initcall (fn=0xffffffff832fb800 <virtio_net_driver_init at /home/hawk/Desktop/mqemu/kernel/drivers/net/virtio_net.c:5037>) at /home/hawk/Desktop/mqemu/kernel/init/main.c:1238
//#18 0xffffffff832aa0ae in do_initcall_level (level=6, command_line=0xffff888003a593c0 "rdinit") at /home/hawk/Desktop/mqemu/kernel/init/main.c:1300
//#19 do_initcalls () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1316
//#20 do_basic_setup () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1335
//#21 kernel_init_freeable () at /home/hawk/Desktop/mqemu/kernel/init/main.c:1548
//#22 0xffffffff81fddbd5 in kernel_init (unused=<optimized out>) at /home/hawk/Desktop/mqemu/kernel/init/main.c:1437
//#23 0xffffffff810bb27f in ret_from_fork (prev=<optimized out>, regs=0xffffc90000017f58, fn=0xffffffff81fddbc0 <kernel_init at /home/hawk/Desktop/mqemu/kernel/init/main.c:1429>, fn_arg=0x0 <fixed_percpu_data>) at /home/hawk/Desktop/mqemu/kernel/arch/x86/kernel/process.c:147
//#24 0xffffffff810022fa in ret_from_fork_asm () at /home/hawk/Desktop/mqemu/kernel/arch/x86/entry/entry_64.S:243
//#25 0x0000000000000000 in ?? ()
	/* serialize netdev register + virtio_device_ready() with ndo_open() */
	rtnl_lock();

	err = register_netdevice(dev);
	...
	virtio_device_ready(vdev);
```

```c
static inline
void virtio_device_ready(struct virtio_device *dev)
{
	unsigned status = dev->config->get_status(dev);
	...
	dev->config->set_status(dev, status | VIRTIO_CONFIG_S_DRIVER_OK);
}
```

QEMU 再次进入 `virtio_pci_common_write()`。这次写入值为 15，也就是 `0x0F`。它先通过 `virtio_set_status()` 更新状态，并调用 virtio-net 的 `virtio_net_set_status()`；随后因为 `DRIVER_OK` 已置位，启动队列的 ioeventfd：

```c
//#0  virtio_pci_start_ioeventfd (proxy=0x55dcb33be5d0) at ../hw/virtio/virtio-pci.c:375
//#1  0x000055dc7d8d846d in virtio_pci_common_write (opaque=0x55dcb33be5d0, addr=20, val=15, size=1) at ../hw/virtio/virtio-pci.c:1732
//#2  0x000055dc7db10ff6 in memory_region_write_accessor (mr=0x55dcb33bf110, addr=20, value=0x7ff6988e28e8, size=1, shift=0, mask=255, attrs=...) at ../system/memory.c:497
//#3  0x000055dc7db1134b in access_with_adjusted_size (addr=20, value=0x7ff6988e28e8, size=1, access_size_min=1, access_size_max=4, access_fn=0x55dc7db10f00 <memory_region_write_accessor>, mr=0x55dcb33bf110, attrs=...) at ../system/memory.c:573
//#4  0x000055dc7db144a4 in memory_region_dispatch_write (mr=0x55dcb33bf110, addr=20, data=15, op=MO_8, attrs=...) at ../system/memory.c:1521
//#5  0x000055dc7db224bc in flatview_write_continue_step (attrs=..., buf=0x7ff69a225028 "\017", len=1, mr_addr=20, l=0x7ff6988e29d0, mr=0x55dcb33bf110) at ../system/physmem.c:2713
//#6  0x000055dc7db22588 in flatview_write_continue (fv=0x7ff6040825e0, addr=4273979412, attrs=..., ptr=0x7ff69a225028, len=1, mr_addr=20, l=1, mr=0x55dcb33bf110) at ../system/physmem.c:2743
//#7  0x000055dc7db226a1 in flatview_write (fv=0x7ff6040825e0, addr=4273979412, attrs=..., buf=0x7ff69a225028, len=1) at ../system/physmem.c:2774
//#8  0x000055dc7db22a89 in address_space_write (as=0x55dc7ec61920 <address_space_memory>, addr=4273979412, attrs=..., buf=0x7ff69a225028, len=1) at ../system/physmem.c:2894
//#9  0x000055dc7db22aed in address_space_rw (as=0x55dc7ec61920 <address_space_memory>, addr=4273979412, attrs=..., buf=0x7ff69a225028, len=1, is_write=true) at ../system/physmem.c:2904
//#10 0x000055dc7db78388 in kvm_cpu_exec (cpu=0x55dcb2ab2b10) at ../accel/kvm/kvm-all.c:2912
//#11 0x000055dc7db7b28e in kvm_vcpu_thread_fn (arg=0x55dcb2ab2b10) at ../accel/kvm/kvm-accel-ops.c:50
//#12 0x000055dc7dd55f51 in qemu_thread_start (args=0x55dcb2abc200) at ../util/qemu-thread-posix.c:541
//#13 0x00007ff699e3973b in start_thread (arg=<optimized out>) at ./nptl/pthread_create.c:448
//#14 0x00007ff699eb74f8 in __GI___clone3 () at ../sysdeps/unix/sysv/linux/x86_64/clone3.S:78
        virtio_set_status(vdev, val & 0xFF);

        if (val & VIRTIO_CONFIG_S_DRIVER_OK) {
            virtio_pci_start_ioeventfd(proxy);
        }
```

`DRIVER_OK` 表示初始化约定已经完成，驱动可以从这里开始向设备提交队列通知，设备也应当在看到该位之后再主动通知 guest。网卡真正开始填充接收缓冲、打开 NAPI，还要等到后续的 `ndo_open()`。到这里，guest 已经按规范接管了 QEMU 准备好的 `virtio-net-pci`：复位完成，特性协商完成，队列已经使能，`device_status` 到达最终的 `0x0F`。此后即可通过 virtqueue 收发报文，由[数据结构](#数据结构)一节提到的 `receive`/`receive_iov` 回调在前后端之间投递数据。

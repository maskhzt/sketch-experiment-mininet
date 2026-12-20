#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# sudo python3 topology/deploy_cm.py

import os
import subprocess
import signal
import time
import json

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

BINARY = os.path.join(
    PROJECT, "capture", "cm_capture"
)

CONFIG_PATH = os.path.join(
    PROJECT, "config", "switch_config.json"
)

RESULT_DIR = None
PROCESSES = []


def get_switch_ports(switch_name):
    """获取交换机的所有 OVS 端口"""

    result = subprocess.run(
        [
            "ovs-vsctl",
            "list-ports",
            switch_name
        ],
        capture_output=True,
        text=True,
        check=True
    )

    return [
        p.strip()
        for p in result.stdout.splitlines()
        if p.strip()
    ]


def load_config():
    """读取并检查 JSON 配置"""

    with open(CONFIG_PATH, "r") as f:
        config = json.load(f)

    default_memory_kb = int(
        config.get("default_memory_kb", 64)
    )

    depth = int(config.get("depth", 2))

    switches = config.get("switches", {})

    if default_memory_kb <= 0:
        raise ValueError("default_memory_kb must be positive")

    # 当前 C++ 使用 CMSketch<KEY_LENGTH, 2>
    if depth != 2:
        raise ValueError(
            "当前 cm_capture.cpp 固定使用 CM_DEPTH=2，"
            "JSON 中的 depth 必须设置为 2"
        )

    if not isinstance(switches, dict):
        raise ValueError("switches must be a JSON object")

    return default_memory_kb, depth, switches


def launch_all_switches():
    """启动所有配置中的 CM 实例"""

    global RESULT_DIR

    if not os.path.isfile(BINARY):
        raise FileNotFoundError(
            "CM binary not found: " + BINARY
        )

    default_memory_kb, depth, switches = load_config()

    timestamp = time.strftime("%Y%m%d_%H%M%S")

    RESULT_DIR = os.path.join(
        PROJECT,
        "results",
        "experiment_" + timestamp
    )

    os.makedirs(RESULT_DIR, exist_ok=True)

    # 按交换机编号排序，例如 s1、s2、s10
    switch_names = sorted(
        switches.keys(),
        key=lambda name: int(name[1:]) if name.startswith("s")
        and name[1:].isdigit() else float("inf")
    )

    if not switch_names:
        raise RuntimeError("No switches configured")

    for switch in switch_names:

        # 获取该交换机的内存大小
        memory_kb = int(
            switches.get(switch, default_memory_kb)
        )

        if memory_kb <= 0:
            raise ValueError(
                switch + " memory must be positive"
            )

        memory_bytes = memory_kb * 1024

        # 获取交换机端口
        ports = get_switch_ports(switch)

        if not ports:
            raise RuntimeError(
                "No ports found for " + switch
            )

        output_file = os.path.join(
            RESULT_DIR,
            switch + ".csv"
        )

        log_file = os.path.join(
            RESULT_DIR,
            switch + ".log"
        )

        # 参数顺序：
        # cm_capture switch output.csv memory_bytes depth ports...
        cmd = [
            BINARY,
            switch,
            output_file,
            str(memory_bytes),
            str(depth)
        ] + ports

        print("\n[DEPLOY]", switch)
        print("[MEMORY]", memory_kb, "KB")
        print("[DEPTH]", depth)
        print("[PORTS]", ports)

        log_handle = open(log_file, "w")

        try:
            process = subprocess.Popen(
                cmd,
                stdout=log_handle,
                stderr=subprocess.STDOUT
            )
        except Exception:
            log_handle.close()
            raise

        PROCESSES.append({
            "switch": switch,
            "process": process,
            "log_handle": log_handle,
            "memory_kb": memory_kb,
            "result_file": output_file,
            "log_file": log_file
        })

        time.sleep(0.1)

    print("\nAll CM instances started.")
    print("Result directory:", RESULT_DIR)


def stop_all_switches():
    """停止所有 CM 实例并保存摘要"""

    global RESULT_DIR

    if RESULT_DIR is None:
        return

    print("\nStopping all CM instances...")

    # 先向所有进程发送 SIGINT
    for item in PROCESSES:

        process = item["process"]

        if process.poll() is None:
            process.send_signal(signal.SIGINT)

    # 等待进程正常退出
    for item in PROCESSES:

        process = item["process"]

        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            print(
                "[WARNING] Force terminating",
                item["switch"]
            )
            process.terminate()

            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

        item["log_handle"].close()

    print("All CM instances stopped.")

    # 保存实验摘要
    summary_path = os.path.join(
        RESULT_DIR,
        "summary.csv"
    )

    with open(summary_path, "w") as f:

        f.write(
            "switch,memory_kb,depth,result_file,log_file,return_code\n"
        )

        for item in PROCESSES:

            process = item["process"]

            f.write(
                "{},{},{},{},{},{}\n".format(
                    item["switch"],
                    item["memory_kb"],
                    2,
                    os.path.basename(item["result_file"]),
                    os.path.basename(item["log_file"]),
                    process.returncode
                )
            )

    print("Summary saved:", summary_path)
    print("Experiment results:", RESULT_DIR)


if __name__ == "__main__":

    try:
        launch_all_switches()

        print("\nCM deployment is running.")
        print("Press Ctrl+C to finish the experiment.")

        while True:
            time.sleep(1)

    except KeyboardInterrupt:
        stop_all_switches()

    except Exception as e:
        print("[ERROR]", e)
        stop_all_switches()
        raise

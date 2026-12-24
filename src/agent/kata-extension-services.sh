#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The generator orders this barrier after all extension mounts. Only trusted
# extension images may supply units. Nothing here reads workload initdata.
set -euo pipefail
shopt -s nullglob
units=()
runtime=/run/systemd/system
mkdir -p "$runtime"

for file in /run/kata-extensions/*/etc/kata-extensions/services/*.service; do
    name=${file##*/}
    if [[ ! -f "$file" || -L "$file" || ! "$name" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*\.service$ ]]; then
        echo "Invalid extension service: $file" >&2
        exit 1
    fi
    # Never shadow a base unit or silently resolve a duplicate by mount order.
    for dir in /etc/systemd/system /usr/lib/systemd/system "$runtime"; do
        if [[ -e "$dir/$name" || -L "$dir/$name" ]]; then
            echo "Conflicting service: $name" >&2
            exit 1
        fi
    done
    echo "Registering $name from $file"
    ln -s "$file" "$runtime/$name"
    units+=("$name")
done

# Data-only extensions export no services. Register all providers before
# starting any of them so systemd can order cross-extension dependencies.
if (( ${#units[@]} )); then
    systemctl daemon-reload
    systemctl start "${units[@]}"
    for name in "${units[@]}"; do
        systemctl is-active --quiet "$name" || {
            echo "Extension service did not become active: $name" >&2
            exit 1
        }
    done
    echo "Extension services ready: ${units[*]}"
fi

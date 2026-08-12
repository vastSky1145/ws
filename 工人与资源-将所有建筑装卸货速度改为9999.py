import os
import re

folder = r"E:\SteamLibrary\steamapps\common\SovietRepublic\media_soviet\buildings_types"

if not os.path.isdir(folder):
    print("文件夹不存在")
    raise SystemExit(1)

ini_files = [
    filename
    for filename in os.listdir(folder)
    if filename.lower().endswith(".ini")
]

for ini_file in ini_files:
    file_path = os.path.join(folder, ini_file)

    # 根据实际文件编码调整 encoding
    with open(file_path, "r", encoding="utf-8") as file:
        content = file.read()

    lines_to_add = []

    if "$VEHICLE_LOADING_FACTOR" not in content:
        lines_to_add.append("$VEHICLE_LOADING_FACTOR 9999")

    if "$VEHICLE_UNLOADING_FACTOR" not in content:
        lines_to_add.append("$VEHICLE_UNLOADING_FACTOR 9999")

    # 两个配置项都存在时，不修改文件
    if not lines_to_add:
        continue

    insertion = "\n".join(lines_to_add)

    # 查找最后一个独立成行的 end，并在其前面插入配置
    matches = list(
        re.finditer(
            r"(?im)^[ \t]*end[ \t]*$",
            content
        )
    )

    if matches:
        last_end = matches[-1]
        before_end = content[:last_end.start()].rstrip()
        end_line = content[last_end.start():last_end.end()]
        after_end = content[last_end.end():]

        content = (
            before_end
            + "\n"
            + insertion
            + "\n"
            + end_line
            + after_end
        )
    else:
        # 文件中没有找到 end 时，在文件末尾补充
        content = (
            content.rstrip()
            + "\n"
            + insertion
            + "\nend\n"
        )

    with open(file_path, "w", encoding="utf-8", newline="") as file:
        file.write(content)

    print(f"已修改：{ini_file}，添加：{', '.join(lines_to_add)}")
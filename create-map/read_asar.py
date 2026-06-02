import struct, json, sys

ASAR_PATH = "C:/Program Files/skadi/resources/app.asar"

def read_asar_header(asar_path):
    with open(asar_path, 'rb') as f:
        hdr_prefix = f.read(16)
        s4 = struct.unpack_from('<I', hdr_prefix, 12)[0]
        header_json = f.read(s4).decode('utf-8')
        data_offset = 16 + s4
    return json.loads(header_json), data_offset

def find_node(hdr, file_path):
    parts = [p for p in file_path.split('/') if p]
    node = hdr
    for part in parts:
        if 'files' not in node or part not in node['files']:
            return None
        node = node['files'][part]
    return node

def extract_file(asar_path, file_path):
    hdr, data_offset = read_asar_header(asar_path)
    node = find_node(hdr, file_path)
    if node is None:
        return None
    offset = int(node['offset'])
    size = int(node['size'])
    with open(asar_path, 'rb') as f:
        f.seek(data_offset + offset)
        return f.read(size)

def list_all_files(node, path=''):
    results = []
    if 'files' in node:
        for name, child in node['files'].items():
            results.extend(list_all_files(child, path + '/' + name))
    elif 'offset' in node:
        results.append((path, int(node.get('size', 0)), int(node.get('offset', 0))))
    return results

if __name__ == '__main__':
    import sys
    if len(sys.argv) < 2:
        print("Usage: read_asar.py <file_path_in_asar>")
        print("       read_asar.py --list [filter]")
        sys.exit(1)

    if sys.argv[1] == '--list':
        hdr, _ = read_asar_header(ASAR_PATH)
        files = list_all_files(hdr)
        filter_str = sys.argv[2].lower() if len(sys.argv) > 2 else ''
        for path, size, offset in files:
            if not filter_str or filter_str in path.lower():
                print(f"{path}  size={size}  offset={offset}")
    else:
        content = extract_file(ASAR_PATH, sys.argv[1])
        if content is None:
            print(f"File not found: {sys.argv[1]}", file=sys.stderr)
            sys.exit(1)
        sys.stdout.buffer.write(content)

import csv
from pathlib import Path
from collections import Counter

csv_file_path=Path.home()  / "Downloads" / "1790573329_19.csv"

csv.field_size_limit(10_000_000)
with csv_file_path.open("r", encoding="utf-8-sig",errors="surrogateescape",newline="") as file:
    logs=list(csv.DictReader(file))
    
    
print("Total logs:", len(logs))
source_counts = Counter(log["sourcetype"] for log in logs)
print("Source types:", len(source_counts))

for source, count in source_counts.most_common(10):
    print(f"{source}: {count}")

from pathlib import Path
p = Path('/opt/trustedge-p1-stage/trustedge/detection.py').read_text()
idx = p.find('def process(self')
chunk = p[idx:idx + 1400]
print(chunk)
print('---')
print('percent_100_in_process', '% 100' in chunk)
print('train_if_buf_in_file', 'train_if(buf' in p)

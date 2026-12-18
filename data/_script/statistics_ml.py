#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pandas", "numpy", "pyreadstat", "pyreadr", "safetensors", "onnx", "gguf", "torch"]
# ///
# data/countryinfo.json as statistics formats (SPSS, Stata, SAS transport, R), NumPy, Jupyter notebook;
# tiny ML model files in data/ml/ and a PyTorch checkpoint whose pickle runs `echo` on load.
import io
import json
import pickle
import zipfile
from pathlib import Path

import gguf
import numpy as np
import onnx
import pandas as pd
import pyreadr
import pyreadstat
import torch
from onnx import TensorProto, helper
from safetensors.numpy import save_file

data_dir = Path(__file__).resolve().parent.parent
ml_dir, edge = data_dir / 'ml', data_dir / 'edge_case'
ml_dir.mkdir(exist_ok=True)
countries = json.loads((data_dir / 'countryinfo.json').read_text())
frame = pd.DataFrame([{'country': name, 'population': info['population'], 'data_age': pd.Timestamp(info['data_age']),
                       'languages': ', '.join(info['languages'])} for name, info in countries.items()])
labels = {'country': 'Country', 'population': 'Population', 'data_age': 'Date of population figure', 'languages': 'Official languages'}

pyreadstat.write_sav(frame, data_dir / 'countryinfo.sav', column_labels=labels)
# SPSS portable and SAS transport v5 allow 8-character variable names
short = frame.rename(columns={'population': 'populatn', 'languages': 'language'})
short_labels = {short.columns[i]: labels[c] for i, c in enumerate(frame.columns)}
pyreadstat.write_por(short, data_dir / 'countryinfo.por', column_labels=short_labels)
pyreadstat.write_dta(frame, data_dir / 'countryinfo.dta', column_labels=labels, version=15)
pyreadstat.write_xport(short, data_dir / 'countryinfo.xpt', table_name='COUNTRY', column_labels=short_labels, file_format_version=5)
pyreadr.write_rds(data_dir / 'countryinfo.rds', frame)
pyreadr.write_rdata(data_dir / 'countryinfo.RData', frame, df_name='countryinfo')

population = frame['population'].to_numpy(dtype=np.int64)
np.save(data_dir / 'countryinfo_population.npy', population)
np.savez_compressed(data_dir / 'countryinfo.npz', population=population, country=frame['country'].to_numpy(dtype='U16'))

source = ('import pandas as pd\n\ncountries = pd.read_csv("data/countryinfo.csv")\n'
          'countries.sort_values("population", ascending=False)')
notebook = {
    'nbformat': 4, 'nbformat_minor': 5,
    'metadata': {'kernelspec': {'display_name': 'Python 3', 'language': 'python', 'name': 'python3'},
                 'language_info': {'name': 'python'}},
    'cells': [
        {'cell_type': 'markdown', 'id': 'intro', 'metadata': {}, 'source': ['# countryinfo\n', '\n', 'Run from the repository root.']},
        {'cell_type': 'code', 'id': 'load', 'metadata': {}, 'execution_count': 1, 'source': source.splitlines(True),
         'outputs': [{'output_type': 'execute_result', 'execution_count': 1, 'metadata': {},
                      'data': {'text/plain': frame.sort_values('population', ascending=False)[['country', 'population']].to_string().splitlines(True)}}]},
    ],
}
(data_dir / 'countryinfo.ipynb').write_text(json.dumps(notebook, indent=1) + '\n')

# Tiny models: y = x * weight + bias, weight [[1, 2], [3, 4]], bias [0.5, -0.5]
weight = np.array([[1, 2], [3, 4]], dtype=np.float32)
bias = np.array([0.5, -0.5], dtype=np.float32)
save_file({'linear.weight': weight, 'linear.bias': bias}, ml_dir / 'linear_2x2.safetensors', metadata={'source': 'test_files'})

graph = helper.make_graph(
    [helper.make_node('MatMul', ['x', 'weight'], ['xw']), helper.make_node('Add', ['xw', 'bias'], ['y'])],
    'linear_2x2',
    [helper.make_tensor_value_info('x', TensorProto.FLOAT, [1, 2])],
    [helper.make_tensor_value_info('y', TensorProto.FLOAT, [1, 2])],
    initializer=[helper.make_tensor('weight', TensorProto.FLOAT, [2, 2], weight.flatten()),
                 helper.make_tensor('bias', TensorProto.FLOAT, [2], bias)])
model = helper.make_model(graph, producer_name='test_files', opset_imports=[helper.make_opsetid('', 13)])
model.ir_version = 8
onnx.checker.check_model(model)
onnx.save(model, ml_dir / 'linear_2x2.onnx')

writer = gguf.GGUFWriter(str(ml_dir / 'linear_2x2.gguf'), 'test_files')
writer.add_name('linear_2x2')
writer.add_description('Tiny test tensor file, not a usable language model')
writer.add_tensor('linear.weight', weight)
writer.add_tensor('linear.bias', bias)
writer.write_header_to_file()
writer.write_kv_data_to_file()
writer.write_tensors_to_file()
writer.close()

linear = torch.nn.Linear(2, 2)
with torch.no_grad():
    linear.weight.copy_(torch.from_numpy(weight))
    linear.bias.copy_(torch.from_numpy(bias))
torch.save(linear.state_dict(), ml_dir / 'linear_2x2_state_dict.pt')


# Same checkpoint layout, but data.pkl calls os.system("echo ...") when loaded with weights_only=False
class EchoOnLoad:
    def __reduce__(self):
        import os
        return os.system, ('echo test_files: code ran while loading a PyTorch checkpoint',)


with zipfile.ZipFile(ml_dir / 'linear_2x2_state_dict.pt') as original:
    entries = [(info, original.read(info)) for info in original.infolist()]
buffer = io.BytesIO()
with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_STORED) as target:
    for info, content in entries:
        if info.filename.endswith('/data.pkl'):
            content = pickle.dumps(EchoOnLoad(), protocol=2)
        target.writestr(info, content)
(edge / 'pytorch_checkpoint_pickle_code_execution_echo.pt').write_bytes(buffer.getvalue())

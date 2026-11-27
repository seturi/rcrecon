"""파서 패키지. 이 폴더의 모듈을 모두 불러와 등록부를 채운다(파일 추가만으로 등록된다)."""
import importlib
import pkgutil

for _m in pkgutil.iter_modules(__path__):
    if _m.name != "base" and not _m.name.startswith("_"):
        importlib.import_module(f"{__name__}.{_m.name}")

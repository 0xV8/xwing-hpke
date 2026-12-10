# Python registration: the wheel built by maturin, installed with uv into a fresh venv.
PY="$ART/py"
PYDIR="$E2E/python"

python_install() {
  export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}" CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
  rm -rf "$ART/dist/py" "$PY"; mkdir -p "$ART/dist/py"
  (cd "$ROOT/bindings/python" && scripts/build-release.sh --out "$ART/dist/py") || return 1
  local wheel; wheel="$(ls "$ART"/dist/py/xwing_hpke-*.whl)"
  uv venv "$PY" --python 3.13 || return 1
  uv pip install --python "$PY/bin/python" "xwing-hpke[sqlalchemy,django,httpx] @ file://$wheel" \
    fastapi uvicorn flask gunicorn || return 1
  # prove the installed copy is the one imported
  "$PY/bin/python" -c "import xwing_hpke,sys;assert '$PY' in xwing_hpke.__file__, xwing_hpke.__file__" || return 1
}

py_version() { "$PY/bin/python" -c "import importlib.metadata as m,sys;print(m.version(sys.argv[1]))" "$1"; }

register_installer python python_install
register_server py-fastapi "$PY/bin/python -m uvicorn --app-dir $PYDIR fastapi_server:app --host 127.0.0.1 --port \$PORT --no-access-log" wk
register_server py-flask   "$PY/bin/gunicorn --chdir $PYDIR -b 127.0.0.1:\$PORT -w 1 flask_server:app" wk
register_server py-django  "$PY/bin/gunicorn --chdir $PYDIR -b 127.0.0.1:\$PORT -w 1 django_server:application" wk
register_client py-httpx   "$PY/bin/python $PYDIR/client.py"
register_db py-sqlalchemy  "$PY/bin/python $PYDIR/db_sqlalchemy.py"
register_db py-django-orm  "$PY/bin/python $PYDIR/db_django.py"
register_plain py-plain    "$PY/bin/python $PYDIR/plain.py"

register_version python           "$PY/bin/python --version"
register_version xwing-hpke-wheel "basename \$(ls $ART/dist/py/*.whl)"
for _p in fastapi uvicorn starlette flask gunicorn werkzeug django sqlalchemy httpx; do
  register_version "py:$_p" "py_version $_p"
done

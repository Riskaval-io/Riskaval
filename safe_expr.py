"""
safe_expr.py -- Evaluador seguro de condiciones para RiskAval.

Reemplaza a eval(). En vez de ejecutar la condicion como codigo Python,
la convierte en un arbol (ast) y SOLO acepta un conjunto cerrado de
piezas. Todo lo que no este en la lista se rechaza antes de evaluar.

Permitido:
  - Numeros, textos, True/False/None (y "true"/"false")
  - Nombres del contexto (daily_pnl, params, rules, ...)
  - Comparaciones: < <= > >= == != in, not in, is, is not
  - Logica: and, or, not
  - Aritmetica: + - * / // % y signo negativo
  - Atributos SOLO de "rules" (rules.max_contracts), sin nombres con "_"
  - Indices y .get() SOLO sobre diccionarios: params['x'], params.get('x', 0)
  - Llamadas SOLO a funciones de la lista blanca
  - Listas y tuplas literales: action in ['a', 'b']

Prohibido (lista no exhaustiva): cualquier nombre o atributo con "_",
lambda, comprensiones, asignaciones, f-strings, llamadas a metodos que
no sean .get de un diccionario, acceso a atributos de objetos que no
sean "rules".

Limites anti-abuso: largo maximo de la expresion, profundidad maxima
del arbol, y tamano maximo de numeros en potencias (no hay potencias:
** esta prohibido para evitar calculos gigantes).
"""
import ast
import operator
from types import SimpleNamespace
from typing import Any, Callable, Mapping

MAX_LEN = 2000
MAX_DEPTH = 40


class UnsafeExpression(Exception):
    """La expresion usa algo que no esta permitido."""


_BINOPS: dict[type, Callable[[Any, Any], Any]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
}

_CMPOPS: dict[type, Callable[[Any, Any], bool]] = {
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.In: lambda a, b: a in b,
    ast.NotIn: lambda a, b: a not in b,
    ast.Is: operator.is_,
    ast.IsNot: operator.is_not,
}

class _Evaluator:
    def __init__(self, names: Mapping[str, Any], functions: Mapping[str, Callable]):
        self.names = dict(names)
        self.functions = dict(functions)

    def eval(self, node: ast.AST, depth: int = 0) -> Any:
        if depth > MAX_DEPTH:
            raise UnsafeExpression("Expresion demasiado profunda")
        d = depth + 1

        if isinstance(node, ast.Expression):
            return self.eval(node.body, d)

        if isinstance(node, ast.Constant):
            if isinstance(node.value, (int, float, str, bool, type(None))):
                return node.value
            raise UnsafeExpression(f"Constante no permitida: {type(node.value).__name__}")

        if isinstance(node, ast.Name):
            if node.id.startswith("_"):
                raise UnsafeExpression(f"Nombre no permitido: {node.id}")
            if node.id in ("true", "True"):
                return True
            if node.id in ("false", "False"):
                return False
            if node.id == "None":
                return None
            if node.id in self.names:
                return self.names[node.id]
            if node.id in self.functions:
                raise UnsafeExpression(f"La funcion {node.id} solo se puede llamar, no usar como valor")
            raise UnsafeExpression(f"Nombre desconocido: {node.id}")

        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                result: Any = True
                for v in node.values:
                    result = self.eval(v, d)
                    if not result:
                        return result
                return result
            if isinstance(node.op, ast.Or):
                result = False
                for v in node.values:
                    result = self.eval(v, d)
                    if result:
                        return result
                return result
            raise UnsafeExpression("Operador logico no permitido")

        if isinstance(node, ast.UnaryOp):
            val = self.eval(node.operand, d)
            if isinstance(node.op, ast.Not):
                return not val
            if isinstance(node.op, ast.USub):
                self._require_number(val)
                return -val
            if isinstance(node.op, ast.UAdd):
                self._require_number(val)
                return +val
            raise UnsafeExpression("Operador unario no permitido")

        if isinstance(node, ast.BinOp):
            op = _BINOPS.get(type(node.op))
            if op is None:
                raise UnsafeExpression(f"Operador no permitido: {type(node.op).__name__}")
            left = self.eval(node.left, d)
            right = self.eval(node.right, d)
            self._require_number(left)
            self._require_number(right)
            return op(left, right)

        if isinstance(node, ast.Compare):
            left = self.eval(node.left, d)
            for op_node, comp in zip(node.ops, node.comparators):
                op = _CMPOPS.get(type(op_node))
                if op is None:
                    raise UnsafeExpression("Comparacion no permitida")
                right = self.eval(comp, d)
                if isinstance(op_node, (ast.In, ast.NotIn)) and not isinstance(right, (list, tuple, dict, str)):
                    raise UnsafeExpression("'in' solo se permite sobre listas, tuplas, diccionarios o textos")
                if not op(left, right):
                    return False
                left = right
            return True

        if isinstance(node, (ast.List, ast.Tuple)):
            items = [self.eval(e, d) for e in node.elts]
            return items if isinstance(node, ast.List) else tuple(items)

        if isinstance(node, ast.Attribute):
            if node.attr.startswith("_"):
                raise UnsafeExpression(f"Atributo no permitido: {node.attr}")
            obj = self.eval(node.value, d)
            if not isinstance(obj, SimpleNamespace):
                raise UnsafeExpression("Solo se permiten atributos de 'rules'")
            if not hasattr(obj, node.attr):
                raise UnsafeExpression(f"Regla desconocida: {node.attr}")
            return getattr(obj, node.attr)

        if isinstance(node, ast.Subscript):
            obj = self.eval(node.value, d)
            if not isinstance(obj, dict):
                raise UnsafeExpression("Solo se permiten indices sobre diccionarios")
            key = self.eval(node.slice, d)
            if not isinstance(key, (str, int)):
                raise UnsafeExpression("Clave no permitida")
            if key not in obj:
                raise UnsafeExpression(f"Clave inexistente: {key}")
            return obj[key]

        if isinstance(node, ast.Call):
            if node.keywords:
                raise UnsafeExpression("No se permiten argumentos con nombre")
            if any(isinstance(a, ast.Starred) for a in node.args):
                raise UnsafeExpression("No se permite desempaquetar argumentos")

            # metodo .get de un diccionario: params.get('x', 0)
            if isinstance(node.func, ast.Attribute):
                if node.func.attr != "get":
                    raise UnsafeExpression(f"Metodo no permitido: {node.func.attr}")
                obj = self.eval(node.func.value, d)
                if not isinstance(obj, dict):
                    raise UnsafeExpression(".get() solo se permite sobre diccionarios")
                args = [self.eval(a, d) for a in node.args]
                if not 1 <= len(args) <= 2 or not isinstance(args[0], (str, int)):
                    raise UnsafeExpression(".get() requiere una clave y un valor por defecto opcional")
                return obj.get(*args)

            # funcion de la lista blanca
            if isinstance(node.func, ast.Name) and node.func.id in self.functions:
                args = [self.eval(a, d) for a in node.args]
                return self.functions[node.func.id](*args)

            raise UnsafeExpression("Llamada no permitida")

        raise UnsafeExpression(f"Construccion no permitida: {type(node).__name__}")

    @staticmethod
    def _require_number(v: Any) -> None:
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise UnsafeExpression("La aritmetica solo se permite con numeros")


def compile_expr(expression: str) -> ast.Expression:
    """Valida la forma de la expresion. Lanza UnsafeExpression si no se puede
    leer o es demasiado larga. Las piezas prohibidas se rechazan al evaluar."""
    if not isinstance(expression, str):
        raise UnsafeExpression(f"La condicion debe ser texto, se recibio {type(expression).__name__}")
    if len(expression) > MAX_LEN:
        raise UnsafeExpression("Condicion demasiado larga")
    try:
        return ast.parse(expression, mode="eval")
    except SyntaxError as exc:
        raise UnsafeExpression(f"Sintaxis invalida: {exc.msg}") from exc


def safe_eval(expression: str, names: Mapping[str, Any], functions: Mapping[str, Callable]) -> Any:
    tree = compile_expr(expression)
    return _Evaluator(names, functions).eval(tree)

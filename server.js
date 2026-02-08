const fs = require("fs").promises; // Importamos fs primero
const express = require("express");
const bp = require("body-parser"); // Renombrado a 'bp'
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");

const server = express(); // Ahora la app se llama 'server'
const PUERTO = 4000;
const LLAVE_SECRETA = "MI_CLAVE_SECRETA_123";

// Archivos de base de datos
const DB_USERS = "./users.json";
const DB_TAREAS = "./tareas.json";

// Middleware

server.use(bp.json());

// --- UTILIDADES (Refactorizadas a Arrow Functions) ---

const dbRead = async (archivo) => {
  try {
    const rawData = await fs.readFile(archivo, "utf8");
    return JSON.parse(rawData || "[]");
  } catch (error) {
    // Si el archivo no existe, lo creamos y devolvemos array vacío
    if (error.code === "ENOENT") {
      await fs.writeFile(archivo, "[]");
      return [];
    }
    throw error;
  }
};

const dbWrite = async (archivo, datos) => {
  const texto = JSON.stringify(datos, null, 2);
  await fs.writeFile(archivo, texto);
};

// --- MIDDLEWARE DE AUTENTICACIÓN ---

const protegerRuta = (req, res, next) => {
  const authHeader = req.headers["authorization"];
  
  if (!authHeader) {
    return res.status(401).json({ message: "Falta token" });
  }

  // Separamos "Bearer" del token
  const token = authHeader.split(" ")[1];
  
  if (!token) {
    return res.status(401).json({ message: "Token inválido" });
  }

  try {
    const usuarioDecodificado = jwt.verify(token, LLAVE_SECRETA);
    req.user = usuarioDecodificado;
    next();
  } catch (e) {
    return res.status(401).json({ message: "Token no válido o expirado" });
  }
};

// --- RUTAS DE USUARIO ---

server.post("/register", async (req, res, next) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({ message: "username y password son requeridos" });
    }

    const listaUsuarios = await dbRead(DB_USERS);
    const yaExiste = listaUsuarios.some((u) => u.username === username);

    if (yaExiste) {
      return res.status(409).json({ message: "Usuario ya existe" });
    }

    const passwordHasheado = await bcrypt.hash(password, 10);

    const nuevoRegistro = {
      id: Date.now(),
      username,
      password: passwordHasheado,
    };

    listaUsuarios.push(nuevoRegistro);
    await dbWrite(DB_USERS, listaUsuarios);

    res.status(201).json({ message: "Usuario registrado correctamente" });
  } catch (err) {
    next(err);
  }
});

server.post("/login", async (req, res, next) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({ message: "username y password son requeridos" });
    }

    const usuarios = await dbRead(DB_USERS);
    const usuarioEncontrado = usuarios.find((u) => u.username === username);

    if (!usuarioEncontrado) {
      return res.status(401).json({ message: "Credenciales inválidas" });
    }

    const passwordCorrecto = await bcrypt.compare(password, usuarioEncontrado.password);
    
    if (!passwordCorrecto) {
      return res.status(401).json({ message: "Credenciales inválidas" });
    }

    const tokenAcceso = jwt.sign(
      { id: usuarioEncontrado.id, username: usuarioEncontrado.username },
      LLAVE_SECRETA,
      { expiresIn: "1h" }
    );

    res.json({ message: "Login correcto", token: tokenAcceso });
  } catch (err) {
    next(err);
  }
});

// --- RUTAS DE TAREAS ---

server.get("/tareas", protegerRuta, async (req, res, next) => {
  try {
    const misTareas = await dbRead(DB_TAREAS);
    res.json(misTareas);
  } catch (err) {
    next(err);
  }
});

server.post("/tareas", protegerRuta, async (req, res, next) => {
  try {
    const { titulo, descripcion } = req.body;

    if (!titulo || !descripcion) {
      return res.status(400).json({ message: "titulo y descripcion son requeridos" });
    }

    const listado = await dbRead(DB_TAREAS);

    const tareaNueva = {
      id: Date.now(),
      titulo,
      descripcion,
      creadaPor: req.user.username,
      createdAt: new Date().toISOString(),
    };

    listado.push(tareaNueva);
    await dbWrite(DB_TAREAS, listado);

    res.status(201).json({ message: "Tarea creada", tarea: tareaNueva });
  } catch (err) {
    next(err);
  }
});

server.put("/tareas/:id", protegerRuta, async (req, res, next) => {
  try {
    const idTarea = Number(req.params.id);
    const { titulo, descripcion } = req.body;

    const listado = await dbRead(DB_TAREAS);
    const indice = listado.findIndex((t) => t.id === idTarea);

    if (indice === -1) {
      return res.status(404).json({ message: "Tarea no encontrada" });
    }

    // Actualización condicional
    if (titulo) listado[indice].titulo = titulo;
    if (descripcion) listado[indice].descripcion = descripcion;
    
    listado[indice].updatedAt = new Date().toISOString();

    await dbWrite(DB_TAREAS, listado);

    res.json({ message: "Tarea actualizada", tarea: listado[indice] });
  } catch (err) {
    next(err);
  }
});

server.delete("/tareas/:id", protegerRuta, async (req, res, next) => {
  try {
    const idTarea = Number(req.params.id);
    const listado = await dbRead(DB_TAREAS);
    
    const indice = listado.findIndex((t) => t.id === idTarea);

    if (indice === -1) {
      return res.status(404).json({ message: "Tarea no encontrada" });
    }

    const [tareaEliminada] = listado.splice(indice, 1);
    await dbWrite(DB_TAREAS, listado);

    res.json({ message: "Tarea eliminada", tarea: tareaEliminada });
  } catch (err) {
    next(err);
  }
});

// --- MANEJO DE ERRORES ---

server.use((req, res) => {
  res.status(404).json({ message: "Ruta no encontrada" });
});

server.use((error, req, res, next) => {
  console.error(error.stack || error);
  res.status(500).json({ message: "Error en el servidor" });
});

// --- INICIO DEL SERVIDOR ---

server.listen(PUERTO, () => {
  console.log(`Servidor escuchando peticiones en puerto: ${PUERTO}`);
});
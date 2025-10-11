// Pablo Figueroa Alvarez
// 20.261.584-8
// I.T.I.

import java.io.*;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.*;

// Clase principal del sistema de auditoria
public class SistemaAuditoria {
    private List<PC> listaPCs;
    private List<Usuario> listaUsuarios;
    private List<Vulnerabilidad> listaVulns;
    private Scanner sc;
    private Usuario usuarioLogueado;

    public SistemaAuditoria() {
        listaPCs = new ArrayList<>();
        listaUsuarios = new ArrayList<>();
        listaVulns = new ArrayList<>();
        sc = new Scanner(System.in);
        usuarioLogueado = null;
    }

    public void iniciar() {
        System.out.println("========================================");
        System.out.println("  Sistema de Auditoria - SecureNet");
        System.out.println("========================================\n");

        cargarDatos();

        if (login()) {
            if (usuarioLogueado.esAdmin()) {
                menuAdmin();
            } else {
                menuUsuario();
            }
        } else {
            System.out.println("Login fallido");
        }
    }

    // Carga todos los datos
    private void cargarDatos() {
        System.out.println("Cargando datos...");
        cargarVulnerabilidades();
        cargarPCs();
        cargarPuertos();
        cargarUsuarios();
        System.out.println("Datos cargados!\n");
    }

    private void cargarVulnerabilidades() {
        try {
            BufferedReader br = new BufferedReader(new FileReader("vulnerabilidades.txt"));
            String linea;
            while ((linea = br.readLine()) != null) {
                if (linea.trim().isEmpty()) continue;
                String[] datos = linea.split("\\|");
                if (datos.length == 3) {
                    int puerto = Integer.parseInt(datos[0]);
                    listaVulns.add(new Vulnerabilidad(puerto, datos[1], datos[2]));
                }
            }
            br.close();
        } catch (Exception e) {
            System.out.println("Error: " + e.getMessage());
        }
    }

    private void cargarPCs() {
        try {
            BufferedReader br = new BufferedReader(new FileReader("pcs.txt"));
            String linea;
            while ((linea = br.readLine()) != null) {
                if (linea.trim().isEmpty()) continue;
                String[] datos = linea.split("\\|");
                if (datos.length == 3) {
                    listaPCs.add(new PC(datos[0], datos[1], datos[2]));
                }
            }
            br.close();
        } catch (Exception e) {
            System.out.println("Error: " + e.getMessage());
        }
    }

    private void cargarPuertos() {
        try {
            BufferedReader br = new BufferedReader(new FileReader("puertos.txt"));
            String linea;
            while ((linea = br.readLine()) != null) {
                if (linea.trim().isEmpty()) continue;
                String[] datos = linea.split("\\|");
                if (datos.length == 3) {
                    String idPC = datos[0];
                    int numPuerto = Integer.parseInt(datos[1]);
                    String estado = datos[2];

                    PC pc = buscarPC(idPC);
                    if (pc != null) {
                        Puerto puerto = new Puerto(numPuerto, estado);
                        Vulnerabilidad v = buscarVuln(numPuerto);
                        if (v != null) {
                            puerto.setVulnerabilidad(v);
                        }
                        pc.agregarPuerto(puerto);
                    }
                }
            }
            br.close();
        } catch (Exception e) {
            System.out.println("Error: " + e.getMessage());
        }
    }

    private void cargarUsuarios() {
        try {
            BufferedReader br = new BufferedReader(new FileReader("usuarios.txt"));
            String linea;
            while ((linea = br.readLine()) != null) {
                if (linea.trim().isEmpty()) continue;
                String[] datos = linea.split(";");
                if (datos.length == 3) {
                    listaUsuarios.add(new Usuario(datos[0], datos[1], datos[2]));
                }
            }
            br.close();
        } catch (Exception e) {
            System.out.println("Error: " + e.getMessage());
        }
    }

    private boolean login() {
        System.out.println("=== LOGIN ===");
        System.out.print("Usuario: ");
        String user = sc.nextLine();
        System.out.print("Password: ");
        String pass = sc.nextLine();

        String hash = hashear(pass);

        for (Usuario u : listaUsuarios) {
            if (u.getUsername().equals(user) && u.getPasswordHash().equals(hash)) {
                usuarioLogueado = u;
                System.out.println("\nBienvenido " + user + "!");
                System.out.println("Rol: " + u.getRol() + "\n");
                return true;
            }
        }
        return false;
    }

    private String hashear(String password) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(password.getBytes("UTF-8"));
            return Base64.getEncoder().encodeToString(hash);
        } catch (Exception e) {
            return "";
        }
    }

    private PC buscarPC(String id) {
        for (PC pc : listaPCs) {
            if (pc.getId().equals(id)) {
                return pc;
            }
        }
        return null;
    }

    private Vulnerabilidad buscarVuln(int puerto) {
        for (Vulnerabilidad v : listaVulns) {
            if (v.getPuerto() == puerto) {
                return v;
            }
        }
        return null;
    }

    // Menu del admin
    private void menuAdmin() {
        while (true) {
            System.out.println("\n=== MENU ADMINISTRADOR ===");
            System.out.println("1. Ver lista completa de PCs");
            System.out.println("2. Agregar o eliminar PC");
            System.out.println("3. Clasificar PCs por riesgo");
            System.out.println("4. Salir");
            System.out.print("Opcion: ");

            int op = leerInt();

            switch (op) {
                case 1:
                    verListaCompleta();
                    break;
                case 2:
                    gestionarPCs();
                    break;
                case 3:
                    clasificarRiesgo();
                    break;
                case 4:
                    return;
                default:
                    System.out.println("Opcion invalida");
            }
        }
    }

    private void verListaCompleta() {
        System.out.println("\n=== LISTA COMPLETA DE PCs ===");
        for (PC pc : listaPCs) {
            System.out.println("\n" + pc.toString());
            System.out.println("Puertos:");
            for (Puerto p : pc.getPuertos()) {
                System.out.println("  " + p.toString());
            }
            System.out.println("Riesgo: " + pc.calcularNivelRiesgo());
            System.out.println("Clase: " + pc.obtenerClaseIP());
        }
    }

    private void gestionarPCs() {
        System.out.println("\n1. Agregar");
        System.out.println("2. Eliminar");
        System.out.print("Opcion: ");
        int op = leerInt();

        if (op == 1) {
            agregarPC();
        } else if (op == 2) {
            eliminarPC();
        }
    }

    private void agregarPC() {
        System.out.println("\n=== AGREGAR PC ===");
        System.out.print("ID: ");
        String id = sc.nextLine();

        if (buscarPC(id) != null) {
            System.out.println("Ya existe ese ID");
            return;
        }

        System.out.print("IP: ");
        String ip = sc.nextLine();
        System.out.print("SO: ");
        String so = sc.nextLine();

        PC nuevo = new PC(id, ip, so);

        System.out.print("Cuantos puertos? ");
        int cant = leerInt();

        for (int i = 0; i < cant; i++) {
            System.out.println("\nPuerto " + (i+1));
            System.out.print("Numero: ");
            int num = leerInt();
            System.out.print("Estado (Abierto/Cerrado): ");
            String est = sc.nextLine();

            Puerto p = new Puerto(num, est);
            Vulnerabilidad v = buscarVuln(num);
            if (v != null) {
                p.setVulnerabilidad(v);
            }
            nuevo.agregarPuerto(p);
        }

        listaPCs.add(nuevo);
        System.out.println("\nPC agregado!");
    }

    private void eliminarPC() {
        System.out.println("\n=== ELIMINAR PC ===");
        System.out.print("ID: ");
        String id = sc.nextLine();

        PC pc = buscarPC(id);
        if (pc == null) {
            System.out.println("No existe ese PC");
            return;
        }

        System.out.println(pc.toString());
        System.out.print("Seguro? (S/N): ");
        String conf = sc.nextLine();

        if (conf.equalsIgnoreCase("S")) {
            listaPCs.remove(pc);
            System.out.println("Eliminado!");
        }
    }

    private void clasificarRiesgo() {
        System.out.println("\n=== CLASIFICACION POR RIESGO ===");

        List<PC> bajo = new ArrayList<>();
        List<PC> medio = new ArrayList<>();
        List<PC> alto = new ArrayList<>();

        for (PC pc : listaPCs) {
            String r = pc.calcularNivelRiesgo();
            if (r.equals("Bajo")) {
                bajo.add(pc);
            } else if (r.equals("Medio")) {
                medio.add(pc);
            } else {
                alto.add(pc);
            }
        }

        mostrarRiesgo("ALTO", alto);
        mostrarRiesgo("MEDIO", medio);
        mostrarRiesgo("BAJO", bajo);
    }

    private void mostrarRiesgo(String nivel, List<PC> lista) {
        System.out.println("\n--- " + nivel + " ---");
        if (lista.isEmpty()) {
            System.out.println("Ninguno");
            return;
        }

        for (PC pc : lista) {
            System.out.println("\n" + pc.toString());
            System.out.println("Vulnerabilidades:");
            List<Vulnerabilidad> vulns = pc.obtenerVulnerabilidades();
            if (vulns.isEmpty()) {
                System.out.println("  Ninguna");
            } else {
                for (Vulnerabilidad v : vulns) {
                    System.out.println("  - " + v.toString());
                }
            }
        }
    }

    // Menu del usuario
    private void menuUsuario() {
        while (true) {
            System.out.println("\n=== MENU USUARIO ===");
            System.out.println("1. Ver lista de PCs");
            System.out.println("2. Escanear PC");
            System.out.println("3. Ver puertos abiertos");
            System.out.println("4. Ordenar por IP");
            System.out.println("5. Salir");
            System.out.print("Opcion: ");

            int op = leerInt();

            switch (op) {
                case 1:
                    verLista();
                    break;
                case 2:
                    escanear();
                    break;
                case 3:
                    verPuertosAbiertos();
                    break;
                case 4:
                    ordenarIP();
                    break;
                case 5:
                    return;
                default:
                    System.out.println("Opcion invalida");
            }
        }
    }

    private void verLista() {
        System.out.println("\n=== LISTA DE PCs ===");
        for (PC pc : listaPCs) {
            System.out.println(pc.toString() + " | " + pc.obtenerClaseIP());
        }
    }

    private void escanear() {
        System.out.println("\n=== ESCANEAR PC ===");
        System.out.print("ID del PC: ");
        String id = sc.nextLine();

        PC pc = buscarPC(id);
        if (pc == null) {
            System.out.println("No existe");
            return;
        }

        System.out.println("\nEscaneando " + pc.getId() + "...");
        System.out.println(pc.toString());
        System.out.println("\nPuertos:");

        for (Puerto p : pc.getPuertos()) {
            System.out.println("  " + p.toString());
        }

        String riesgo = pc.calcularNivelRiesgo();
        System.out.println("\nRiesgo: " + riesgo);

        guardarReporte(pc, riesgo);
        System.out.println("\nReporte guardado en reportes.txt");
    }

    private void guardarReporte(PC pc, String riesgo) {
        try {
            FileWriter fw = new FileWriter("reportes.txt", true);
            PrintWriter pw = new PrintWriter(fw);

            SimpleDateFormat sdf = new SimpleDateFormat("dd/MM/yyyy HH:mm:ss");
            String fecha = sdf.format(new Date());

            pw.println("========================================");
            pw.println("REPORTE DE ESCANEO");
            pw.println("========================================");
            pw.println("Fecha: " + fecha);
            pw.println("Usuario: " + usuarioLogueado.getUsername());
            pw.println("PC: " + pc.getId());
            pw.println("IP: " + pc.getIp());
            pw.println("SO: " + pc.getSistemaOperativo());
            pw.println("\nPuertos:");
            for (Puerto p : pc.getPuertos()) {
                pw.println("  " + p.toString());
            }
            pw.println("\nRiesgo: " + riesgo);
            pw.println("\nVulnerabilidades:");
            List<Vulnerabilidad> vulns = pc.obtenerVulnerabilidades();
            if (vulns.isEmpty()) {
                pw.println("  Ninguna");
            } else {
                for (Vulnerabilidad v : vulns) {
                    pw.println("  - " + v.toString());
                }
            }
            pw.println("========================================\n");

            pw.close();
        } catch (Exception e) {
            System.out.println("Error: " + e.getMessage());
        }
    }

    private void verPuertosAbiertos() {
        System.out.println("\n=== PUERTOS ABIERTOS EN LA RED ===");
        int total = 0;

        for (PC pc : listaPCs) {
            List<Puerto> abiertos = new ArrayList<>();
            for (Puerto p : pc.getPuertos()) {
                if (p.estaAbierto()) {
                    abiertos.add(p);
                    total++;
                }
            }

            if (!abiertos.isEmpty()) {
                System.out.println("\n" + pc.toString());
                for (Puerto p : abiertos) {
                    System.out.print("  " + p.toString());
                    if (p.getVulnerabilidad() != null) {
                        System.out.println("\n    -> " + p.getVulnerabilidad().getNombre());
                        System.out.println("       " + p.getVulnerabilidad().getDescripcion());
                    } else {
                        System.out.println();
                    }
                }
            }
        }

        System.out.println("\nTotal: " + total + " puertos abiertos");
    }

    private void ordenarIP() {
        System.out.println("\n=== ORDENAR POR CLASE DE IP ===");

        List<PC> claseA = new ArrayList<>();
        List<PC> claseB = new ArrayList<>();
        List<PC> claseC = new ArrayList<>();

        for (PC pc : listaPCs) {
            String clase = pc.obtenerClaseIP();
            if (clase.equals("Clase A")) {
                claseA.add(pc);
            } else if (clase.equals("Clase B")) {
                claseB.add(pc);
            } else if (clase.equals("Clase C")) {
                claseC.add(pc);
            }
        }

        mostrarClase("CLASE A", claseA);
        mostrarClase("CLASE B", claseB);
        mostrarClase("CLASE C", claseC);
    }

    private void mostrarClase(String nombre, List<PC> lista) {
        System.out.println("\n--- " + nombre + " ---");
        if (lista.isEmpty()) {
            System.out.println("Ninguno");
        } else {
            for (PC pc : lista) {
                System.out.println("  " + pc.toString());
            }
        }
    }

    private int leerInt() {
        try {
            return Integer.parseInt(sc.nextLine());
        } catch (Exception e) {
            return -1;
        }
    }

    public static void main(String[] args) {
        SistemaAuditoria sistema = new SistemaAuditoria();
        sistema.iniciar();
    }
}

// Pablo Figueroa Alvarez
// 20.261.584-8
// I.T.I.
import java.util.ArrayList;
import java.util.List;

// Clase que representa un PC de la red
public class PC {
    private String id;
    private String ip;
    private String sistemaOperativo;
    private List<Puerto> puertos;

    public PC(String id, String ip, String sistemaOperativo) {
        this.id = id;
        this.ip = ip;
        this.sistemaOperativo = sistemaOperativo;
        this.puertos = new ArrayList<>();
    }

    public String getId() {
        return id;
    }

    public String getIp() {
        return ip;
    }

    public String getSistemaOperativo() {
        return sistemaOperativo;
    }

    public List<Puerto> getPuertos() {
        return puertos;
    }

    public void agregarPuerto(Puerto puerto) {
        this.puertos.add(puerto);
    }

    // Calcula el nivel de riesgo segun vulnerabilidades
    public String calcularNivelRiesgo() {
        int vulns = 0;
        for (Puerto p : puertos) {
            if (p.estaAbierto() && p.getVulnerabilidad() != null) {
                vulns++;
            }
        }

        if (vulns <= 1) {
            return "Bajo";
        } else if (vulns == 2) {
            return "Medio";
        } else {
            return "Alto";
        }
    }

    public List<Vulnerabilidad> obtenerVulnerabilidades() {
        List<Vulnerabilidad> resultado = new ArrayList<>();
        for (Puerto p : puertos) {
            if (p.estaAbierto() && p.getVulnerabilidad() != null) {
                resultado.add(p.getVulnerabilidad());
            }
        }
        return resultado;
    }

    // Devuelve la clase de la IP
    public String obtenerClaseIP() {
        String[] partes = ip.split("\\.");
        int primero = Integer.parseInt(partes[0]);

        if (primero >= 0 && primero <= 127) {
            return "Clase A";
        } else if (primero >= 128 && primero <= 191) {
            return "Clase B";
        } else if (primero >= 192 && primero <= 223) {
            return "Clase C";
        } else {
            return "Desconocida";
        }
    }

    public String toString() {
        return "ID: " + id + " | IP: " + ip + " | SO: " + sistemaOperativo;
    }
}

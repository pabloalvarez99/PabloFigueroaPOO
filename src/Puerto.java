// Pablo Figueroa Alvarez
// 20.261.584-8
// I.T.I.
// Clase Puerto para representar los puertos de un PC
public class Puerto {
    private int numero;
    private String estado;
    private Vulnerabilidad vulnerabilidad;

    public Puerto(int numero, String estado) {
        this.numero = numero;
        this.estado = estado;
        this.vulnerabilidad = null;
    }

    public int getNumero() {
        return numero;
    }

    public String getEstado() {
        return estado;
    }

    public Vulnerabilidad getVulnerabilidad() {
        return vulnerabilidad;
    }

    public void setVulnerabilidad(Vulnerabilidad vulnerabilidad) {
        this.vulnerabilidad = vulnerabilidad;
    }

    public boolean estaAbierto() {
        return estado.equalsIgnoreCase("Abierto");
    }

    public String toString() {
        String info = "Puerto " + numero + " - " + estado;
        if (vulnerabilidad != null && estaAbierto()) {
            info += " (Vulnerabilidad: " + vulnerabilidad.getNombre() + ")";
        }
        return info;
    }
}

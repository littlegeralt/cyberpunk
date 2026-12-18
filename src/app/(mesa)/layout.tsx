import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";
import { LogoutButton } from "@/components/logout-button";
import { NavLink } from "@/components/nav-link";

export default async function MesaLayout({ children }: { children: React.ReactNode }) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();

  if (!user) redirect("/login");

  const { data: perfil } = await supabase
    .from("profiles")
    .select("nome_exibicao, papel_mesa")
    .eq("id", user.id)
    .single();

  const { data: config } = await supabase
    .from("config_mesa")
    .select("implantes_liberadas")
    .eq("id", 1)
    .maybeSingle();

  const ehMestre = perfil?.papel_mesa === "mestre";
  const mostrarImplantes = ehMestre || config?.implantes_liberadas === true;
  const colunas = 2 + (mostrarImplantes ? 1 : 0) + (ehMestre ? 1 : 0);

  return (
    <div className="shell">
      <header className="topo">
        <div>
          <span className="nome">{perfil?.nome_exibicao ?? "Sem perfil"}</span>
          <span className="papel">{ehMestre ? "Mestre" : "Player"}</span>
        </div>
        <LogoutButton />
      </header>

      <main className="conteudo">{children}</main>

      <nav
        className="navegacao"
        aria-label="Navegação principal"
        style={{ gridTemplateColumns: `repeat(${colunas}, 1fr)` }}
      >
        <NavLink href="/">Início</NavLink>
        <NavLink href="/ficha">Ficha</NavLink>
        {mostrarImplantes && <NavLink href="/implantes">Implantes</NavLink>}
        <NavLink href="/cena">Cena</NavLink>
        {ehMestre && <NavLink href="/mestre">Mestre</NavLink>}
      </nav>
    </div>
  );
}

import Bomsmith.Spdx3To2.Types

namespace Bomsmith.Stage1

open Bomsmith.Spdx2.Json

instance (d : Doc) : Decidable (I1 d) := by unfold I1; infer_instance

instance (d : Doc) : Decidable (I2 d) := by unfold I2 Resolves ExternalRefTo; infer_instance

instance (d : Doc) : Decidable (I3 d) := by unfold I3 Resolves ExternalRefTo; infer_instance

instance (d : Doc) : Decidable (I4 d) := by unfold I4 ExternalRefTo; infer_instance

instance (d : Doc) : Decidable (I5 d) := by unfold I5; infer_instance

instance (d : Doc) : Decidable (I7 d) := by unfold I7; infer_instance

instance (d : Doc) : Decidable (Valid2 d) := by unfold Valid2; infer_instance

end Bomsmith.Stage1
